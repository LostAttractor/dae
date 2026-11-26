self: {
  name = "dae";

  nodes.machine = { pkgs, ... }: {
    imports = [ self.nixosModules.dae ];
    environment.systemPackages = [ pkgs.bpftools pkgs.curl pkgs.python3 ];
    networking.firewall.allowedTCPPorts = [ 18080 ];
    virtualisation.cores = 2;
    services.dae = {
      enable = true;
      config = ''
        global {
          lan_interface: br-test
          auto_config_kernel_parameter: true
          disable_waiting_network: true
        }
        plugins {
          surge {
            module {
              tools: 'file:///etc/dae/tools.sgmodule'
            }
          }
        }
        include { bridge.dae }
      '';
    };
    environment.etc."dae/bridge.dae" = {
      mode = "0600";
      text = "routing { fallback: direct }";
    };
    environment.etc."xdp-pass.o".source = pkgs.runCommand "xdp-pass.o" {
      nativeBuildInputs = [ pkgs.llvmPackages.clang-unwrapped ];
    } ''
      clang -target bpf -O2 -g -c -x c -o "$out" - <<'EOF'
      __attribute__((section("xdp.frags"))) int pass(void *ctx) { return 2; }
      __attribute__((section("license"))) char _license[] = "GPL";
      EOF
    '';
    # A generic script runs only on demand and needs neither MITM nor network access.
    environment.etc."dae/tools.sgmodule".text = ''
      [Script]
      runtime.check = type=generic,script-path=runtime.js,timeout=10
    '';
    environment.etc."dae/runtime.js".text = ''
      console.log("surge-check runtime=" + $environment["dae-runtime"]);
      $done();
    '';
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("dae.service")
    machine.succeed("test -e /run/netns/daens")
    machine.succeed("systemctl reload dae.service")
    machine.wait_for_unit("dae.service")
    machine.succeed("dae plugins surge run runtime.check --instance surge --module tools")
    machine.wait_until_succeeds("journalctl -u dae.service | grep -q 'surge-check runtime=nodejs'")

    with subtest("bridge member rules without br_netfilter"):
        machine.succeed("test ! -e /sys/module/br_netfilter")
        machine.succeed("ip link add br-test type bridge && ip addr add 192.0.2.1/24 dev br-test && ip link set br-test up")
        # Steer the bridge and its ports to different CPUs.
        machine.succeed("echo 2 > /sys/class/net/br-test/queues/rx-0/rps_cpus")
        for n in (1, 2):
            machine.succeed(
                f"ip netns add client{n}",
                f"ip link add port{n} type veth peer name eth0 netns client{n}",
                f"ip link set port{n} master br-test up",
                f"ip -n client{n} addr add 192.0.2.{n+1}/24 dev eth0",
                f"ip -n client{n} link set eth0 up",
                f"echo 1 > /sys/class/net/port{n}/queues/rx-0/rps_cpus",
            )
        machine.succeed("systemd-run --unit=bridge-http $(command -v python3) -m http.server 18080 --bind 192.0.2.1")

        def probe(n, port=18080):
            return f"ip netns exec client{n} curl -fsS --noproxy '*' --max-time 1 http://192.0.2.1:{port}/ -o /dev/null"

        for n in (1, 2):
            machine.wait_until_succeeds(probe(n))
        for name, blocked in (("br-test", {1, 2}), ("port1", {1}), ("port2", {2}), ("", set())):
            rule = f"interface({name}) && dport(18080) -> block" if name else ""
            if name == "port2":
                machine.succeed("ip link set dev br-test xdpgeneric obj /etc/xdp-pass.o sec xdp.frags")
                rule += "\nrules { interface(port1) && dport(18081) -> dnat('192.0.2.1:18080') }"
            config = shlex.quote(f"routing {{\n{rule}\nfallback: direct\n}}\n")
            machine.succeed(f"printf %s {config} > /etc/dae/bridge.dae && systemctl reload dae")
            for n in (1, 2):
                check = machine.wait_until_fails if n in blocked else machine.wait_until_succeeds
                check(probe(n), timeout=20)
            if name == "port2":
                machine.wait_until_succeeds(probe(1, 18081), timeout=20)
                machine.fail(probe(2, 18081))
            # Wait for the kernel to release program references after detach.
            observe = machine.wait_until_succeeds if name.startswith("port") else machine.wait_until_fails
            observe("bpftool prog show | grep -wq 'name bridge_rx'", timeout=20)
        machine.succeed("test ! -e /sys/module/br_netfilter && test ! -e /proc/sys/net/bridge/bridge-nf-call-iptables")
  '';
}
