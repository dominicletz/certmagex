defmodule CertMagexTest.AgentBackend do
  @behaviour CertMagex.Storage.Backend
  @agent __MODULE__

  @impl true
  def child, do: {Agent, fn -> %{} end, name: @agent}

  @impl true
  def insert(key, value) do
    Agent.update(@agent, fn map -> Map.put(map, key, value) end)
    :ok
  end

  @impl true
  def delete(key) do
    Agent.update(@agent, fn map -> Map.delete(map, key) end)
  end

  @impl true
  def lookup(key) do
    Agent.get(@agent, fn map -> Map.get(map, key) end)
  end
end

defmodule CertMagexTest.IgnoreBackend do
  @behaviour CertMagex.Storage.Backend

  @impl true
  def child, do: :ignore

  @impl true
  def insert(_key, _value), do: :ok

  @impl true
  def delete(_key), do: :ok

  @impl true
  def lookup(_key), do: nil
end

defmodule CertMagexTest do
  use ExUnit.Case, async: false
  doctest CertMagex

  defp with_storage_backend(backend, fun) do
    previous = Application.get_env(:certmagex, :storage_backend)
    Application.put_env(:certmagex, :storage_backend, backend)

    on_exit(fn ->
      if previous,
        do: Application.put_env(:certmagex, :storage_backend, previous),
        else: Application.delete_env(:certmagex, :storage_backend)
    end)

    fun.()
  end

  describe "sni_fun/1 and :sni_allowed_hosts" do
    test "returns :undefined when the hostname is not in the allow list" do
      previous = Application.get_env(:certmagex, :sni_allowed_hosts)
      Application.put_env(:certmagex, :sni_allowed_hosts, ["good.example.com"])

      on_exit(fn ->
        if previous,
          do: Application.put_env(:certmagex, :sni_allowed_hosts, previous),
          else: Application.delete_env(:certmagex, :sni_allowed_hosts)
      end)

      assert :undefined = CertMagex.sni_fun("scanner.example.com")
    end
  end

  describe "ip?/1" do
    test "returns true for IPv4 addresses" do
      assert CertMagex.ip?("192.168.1.1") == true
      assert CertMagex.ip?("0.0.0.0") == true
    end

    test "returns true for IPv6 addresses" do
      assert CertMagex.ip?("::1") == true
      assert CertMagex.ip?("2001:db8::1") == true
    end

    test "returns false for domain names" do
      assert CertMagex.ip?("example.com") == false
      assert CertMagex.ip?("sub.example.com") == false
    end
  end

  describe "Acmev2.gen_cert/1 with IP identifier" do
    test "raises when provider is zerossl" do
      Application.put_env(:certmagex, :provider, :zerossl)

      assert_raise RuntimeError, ~r/IP certificates are only supported/, fn ->
        CertMagex.Acmev2.gen_cert("192.168.1.1")
      end
    after
      Application.put_env(:certmagex, :provider, :letsencrypt)
    end
  end

  describe "Worker.gen_cert/1" do
    test "reports generation errors without crashing the worker" do
      previous = Application.get_env(:certmagex, :provider)
      domain = "192.0.2.250"

      on_exit(fn ->
        if previous,
          do: Application.put_env(:certmagex, :provider, previous),
          else: Application.delete_env(:certmagex, :provider)
      end)

      Application.put_env(:certmagex, :provider, :zerossl)
      CertMagex.Storage.delete({:cache, domain})
      CertMagex.Storage.delete(domain)

      assert {:error, %RuntimeError{message: message}} = CertMagex.Worker.gen_cert(domain)
      assert message =~ "IP certificates are only supported"
      assert %CertMagex.Worker{} = :sys.get_state(CertMagex.Worker)
    end
  end

  describe "Storage pluggable backend" do
    test "Dets backend keeps historical DETS table name for upgrades" do
      assert {DetsPlus, opts} = CertMagex.Storage.Dets.child()
      assert opts[:name] == CertMagex.Storage
    end

    test "insert/lookup/delete delegate to configured backend" do
      with_storage_backend(CertMagexTest.AgentBackend, fn ->
        {:ok, pid} = Agent.start_link(fn -> %{} end, name: CertMagexTest.AgentBackend)
        on_exit(fn -> if Process.alive?(pid), do: Agent.stop(pid, :normal) end)

        assert :ok = CertMagex.Storage.insert("ec.key", "secret")
        assert "secret" = CertMagex.Storage.lookup("ec.key")
        CertMagex.Storage.delete("ec.key")
        assert CertMagex.Storage.lookup("ec.key") == nil
      end)
    end

    test "backend child/0 returning :ignore yields EmptyWorker child spec" do
      with_storage_backend(CertMagexTest.IgnoreBackend, fn ->
        assert {CertMagex.Storage.EmptyWorker, []} = CertMagex.Storage.child()
      end)
    end
  end

  describe "IP SAN CSR generation" do
    defp ip_string_to_binary!(ip_string) do
      case :inet.parse_address(String.to_charlist(ip_string)) do
        {:ok, {a, b, c, d}} ->
          <<a, b, c, d>>

        {:ok, {a, b, c, d, e, f, g, h}} ->
          <<a::16, b::16, c::16, d::16, e::16, f::16, g::16, h::16>>

        _ ->
          raise "Invalid IP address: #{inspect(ip_string)}"
      end
    end

    test "accepts iPAddress SAN for IPv4" do
      key = X509.PrivateKey.new_ec(:secp256r1)
      ip_octets = ip_string_to_binary!("192.0.2.1") |> :binary.bin_to_list()
      san = X509.Certificate.Extension.subject_alt_name([{:iPAddress, ip_octets}])

      assert is_binary(
               X509.CSR.new(key, "CN=", extension_request: [san])
               |> X509.CSR.to_der()
             )
    end

    test "accepts iPAddress SAN for IPv6" do
      key = X509.PrivateKey.new_ec(:secp256r1)
      ip_octets = ip_string_to_binary!("2001:db8::1") |> :binary.bin_to_list()
      san = X509.Certificate.Extension.subject_alt_name([{:iPAddress, ip_octets}])

      assert is_binary(
               X509.CSR.new(key, "CN=", extension_request: [san])
               |> X509.CSR.to_der()
             )
    end
  end

  describe "insert/2 and insert/3 validity guards" do
    defp make_self_signed_pem(domains, from_offset_sec, to_offset_sec) do
      key = X509.PrivateKey.new_ec(:secp256r1)
      now = DateTime.utc_now() |> DateTime.truncate(:second)
      from = DateTime.add(now, from_offset_sec, :second)
      to = DateTime.add(now, to_offset_sec, :second)
      validity = X509.Certificate.Validity.new(from, to)
      san = X509.Certificate.Extension.subject_alt_name(Enum.map(domains, &{:dNSName, ~c"#{&1}"}))
      cn = hd(domains)

      cert =
        X509.Certificate.self_signed(key, "/CN=#{cn}",
          validity: validity,
          extensions: [subject_alt_name: san]
        )

      {X509.PrivateKey.to_pem(key), X509.Certificate.to_pem(cert), to}
    end

    defp cleanup_domain(domain) do
      CertMagex.Storage.delete({:cache, domain})
      CertMagex.Storage.delete(domain)
      CertMagex.Storage.delete({:last_fail, domain})
      CertMagex.Storage.delete({:last_request, domain})
    end

    test "rejects expired cert into empty cache without storing" do
      domain = "expired-empty.test.example"
      cleanup_domain(domain)
      on_exit(fn -> cleanup_domain(domain) end)

      {key_pem, cert_pem, _to} = make_self_signed_pem([domain], -7200, -3600)

      assert {:error, :expired} = CertMagex.insert(domain, key_pem, cert_pem)
      assert CertMagex.Storage.lookup({:cache, domain}) == nil
    end

    test "rejects expired cert and preserves valid cached cert" do
      domain = "expired-preserve.test.example"
      cleanup_domain(domain)
      on_exit(fn -> cleanup_domain(domain) end)

      {valid_key, valid_cert, valid_to} = make_self_signed_pem([domain], -3600, 30 * 86_400)
      {expired_key, expired_cert, _exp_to} = make_self_signed_pem([domain], -7200, -3600)

      assert {{expected_certs, expected_key}, ^valid_to} =
               CertMagex.insert(domain, valid_key, valid_cert)

      assert {:error, :expired} = CertMagex.insert(domain, expired_key, expired_cert)

      assert {{^expected_certs, ^expected_key}, ^valid_to} =
               CertMagex.Storage.lookup({:cache, domain})

      assert [cert: ^expected_certs, key: ^expected_key] = CertMagex.sni_fun(domain)
    end

    test "preserves newer valid cached cert when inserting older valid cert" do
      domain = "older-skip.test.example"
      cleanup_domain(domain)
      on_exit(fn -> cleanup_domain(domain) end)

      {newer_key, newer_cert, newer_to} = make_self_signed_pem([domain], -3600, 60 * 86_400)
      {older_key, older_cert, _older_to} = make_self_signed_pem([domain], -3600, 30 * 86_400)

      assert newer_entry =
               {{_c, _k}, ^newer_to} =
               CertMagex.insert(domain, newer_key, newer_cert)

      assert ^newer_entry = CertMagex.insert(domain, older_key, older_cert)
      assert ^newer_entry = CertMagex.Storage.lookup({:cache, domain})
    end

    test "replaces older valid cached cert with newer valid cert and clears last_fail" do
      domain = "newer-replace.test.example"
      cleanup_domain(domain)
      on_exit(fn -> cleanup_domain(domain) end)

      {older_key, older_cert, _older_to} = make_self_signed_pem([domain], -3600, 30 * 86_400)
      {newer_key, newer_cert, newer_to} = make_self_signed_pem([domain], -3600, 60 * 86_400)

      assert {{_oc, _ok}, _} = CertMagex.insert(domain, older_key, older_cert)
      CertMagex.Storage.insert({:last_fail, domain}, System.os_time(:second) + 3600)

      assert newer_entry =
               {{_nc, _nk}, ^newer_to} =
               CertMagex.insert(domain, newer_key, newer_cert)

      assert ^newer_entry = CertMagex.Storage.lookup({:cache, domain})
      assert CertMagex.Storage.lookup({:last_fail, domain}) == nil
    end

    test "insert/2 rejects expired multi-SAN cert and preserves existing valid SAN certs" do
      d1 = "multi-san-1.test.example"
      d2 = "multi-san-2.test.example"
      cleanup_domain(d1)
      cleanup_domain(d2)

      on_exit(fn ->
        cleanup_domain(d1)
        cleanup_domain(d2)
      end)

      {valid_key, valid_cert, valid_to} = make_self_signed_pem([d1, d2], -3600, 30 * 86_400)
      {expired_key, expired_cert, _exp_to} = make_self_signed_pem([d1, d2], -7200, -3600)

      assert [entry1, entry2] = CertMagex.insert(valid_key, valid_cert)
      assert elem(entry1, 1) == valid_to
      assert elem(entry2, 1) == valid_to

      assert [{:error, :expired}, {:error, :expired}] =
               CertMagex.insert(expired_key, expired_cert)

      assert CertMagex.Storage.lookup({:cache, d1}) == entry1
      assert CertMagex.Storage.lookup({:cache, d2}) == entry2
    end

    test "Worker.lookup_domain/1 deletes expired legacy raw cert and returns nil" do
      domain = "legacy-expired.test.example"
      cleanup_domain(domain)
      on_exit(fn -> cleanup_domain(domain) end)

      {expired_key, expired_cert, _exp_to} = make_self_signed_pem([domain], -7200, -3600)
      CertMagex.Storage.insert(domain, {:ok, {expired_key, expired_cert}})

      assert CertMagex.Worker.lookup_domain(domain) == nil
      assert CertMagex.Storage.lookup(domain) == nil
      assert CertMagex.Storage.lookup({:cache, domain}) == nil
    end
  end
end
