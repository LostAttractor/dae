#!/usr/bin/env python3
"""Build isolated physinif mutations and measure the real bridge classifier.

Generates production and kernel-test BPF using Make's capacity settings.
Requires root or passwordless sudo, clang, Go and taskset. br_netfilter
is optional. The tracing observer runs system-wide for the duration of
its test. Test links and sysctl writes are confined to network namespaces.
"""

import argparse
import json
import os
import re
import shutil
import tempfile
from pathlib import Path
from ablation import make_runner, medians, replace


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-source", type=Path,
                        help="earlier control/kern snapshot (pre-observer baselines compare SYN without tracing)")
    parser.add_argument("--rounds", type=int, default=5, help="timing rounds; 0 runs only functional ablations")
    parser.add_argument("--benchtime", default="200ms")
    args = parser.parse_args()
    if args.rounds < 0:
        parser.error("--rounds must be nonnegative")
    root = Path(__file__).resolve().parent.parent
    temp_root = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    output = Path(tempfile.mkdtemp(prefix="physinif-ablation-", dir=temp_root))
    print(f"Results: {output}", flush=True)

    run = make_runner(root, output)
    run(["make", "ebpf-test-build"], "prepare.log")
    capacity_flags = run(["make", "-s", "--no-print-directory", "print-bpf-capacity-flags"], "capacities.log").split()

    # Each mutation removes one link in the provenance chain. Require a specific
    # assertion failure, so a verifier/build/privilege error cannot count as success.
    mutations = {
        "full": [],
        "no-read": [("tproxy.c", "is_wan ? 0 : skb_bridge_physinif(skb)", "0", 1)],
        # The single-slot handoff map has no key 1.
        "no-trace": [("bridge.h", "const __u32 key = 0;", "const __u32 key = 1;", 1)],
        "no-match": [("routing.h", "params->physinif == ifindex", "false", 1)],
        "no-zero-guard": [("routing.h", "return ifindex && (", "return (", 1)],
        "no-cache-store": [("tproxy.c", "value->result = *result;", "value->result = *result;\n\tvalue->result.physinif = 0;", 1)],
        "no-cache-restore": [("tproxy.c", "*result = value->result;", "*result = value->result;\n\t\tresult->physinif = 0;", 1)],
        "no-handoff": [("tproxy.c", "result->physinif = params->physinif;", "result->physinif = 0;", 1)],
        # Reconstruct the original four-helper reader for repeatable comparisons
        # after the optimization, without relying on a historical checkout.
        "probe-read": [
            ("bridge.h", "struct skb_ext___dae_bridge *ext;", "struct skb_ext___dae_bridge *ext = NULL;", 1),
            ("bridge.h", "__u8 offset;", "__u8 active = 0, offset = 0;", 1),
            ("bridge.h", "if (!(skb->active_extensions & (1U << id)))", "if (bpf_core_read(&active, sizeof(active), &skb->active_extensions) || !(active & (1U << id)))", 1),
            ("bridge.h", "ext = skb->extensions;\n\tif (!ext)", "if (bpf_core_read(&ext, sizeof(ext), &skb->extensions) || !ext)", 1),
            ("bridge.h", "offset = ext->offset[id];\n\tif (!offset)", "if (bpf_core_read(&offset, sizeof(offset), &ext->offset[id]) || !offset)", 1),
        ],
    }
    expected = {"no-read": "want bridge=", "no-trace": "want bridge=", "no-match": "want bridge=",
                "no-zero-guard": "want bridge=",
                "no-cache-store": "lost cached identity", "no-cache-restore": "lost handoff identity",
                "no-handoff": "lost handoff identity"}
    if args.baseline_source:
        mutations["baseline"] = []
    # Validate and prepare every mutation before spending time on compilation.
    directories = {}
    for name, changes in mutations.items():
        source = args.baseline_source if name == "baseline" else root / "control/kern"
        directory = output / name
        shutil.copytree(source, directory)
        for file, old, new, count in changes:
            path = directory / file
            text = path.read_text()
            path.write_text(replace(text, old, new, count, context=f"{name}/{file}"))
        directories[name] = directory

    objects = {}
    old_baseline = args.baseline_source is not None and not (args.baseline_source / "bridge_rx.h").exists()
    for name, directory in directories.items():
        if name == "baseline" and old_baseline:
            # The current Go fixture binds this map even when tracing is off.
            # Declare it only in the test ELF, after the historical classifier.
            shutil.copyfile(root / "control/kern/bridge_rx.h", directory / "bridge_rx.h")
            with (directory / "tests/bpf_test.c").open("a") as fixture:
                fixture.write('\n#include "../bridge_rx.h"\n')
        obj = directory / "ablation.o"
        run([os.environ.get("CLANG", "clang"), "-O2", "-g", "-target", "bpfel", "-mcpu=v1",
             "-Wall", "-Werror", *capacity_flags, "-I", str(root / "kern"),
             "-c", str(directory / "tests/bpf_test.c"), "-o", str(obj)], f"{name}-compile.log")
        objects[name] = obj

    binary = output / "kern.test"
    run(["go", "test", "-c", "-tags", "dae_bpf_tests", "-o", str(binary), "./control/kern/tests"], "build.log")
    cpu = min(os.sched_getaffinity(0))
    prefix = ["taskset", "-c", str(cpu)] + ([] if os.geteuid() == 0 else ["sudo", "-n"])

    def test_command(name, *flags):
        return prefix + ["env", "GOMAXPROCS=1", f"DAE_BPF_TEST_OBJECT={objects[name]}", str(binary), *flags]

    netfilter = {}
    for name in objects:
        legacy = name == "baseline" and old_baseline
        pattern = "^TestBridgePhysinif$" + ("/^(unavailable|netfilter)$" if legacy else "")
        text = run(test_command(name, "-test.run=" + pattern, "-test.v"),
                   f"{name}-functional.log", expected.get(name))
        skips = re.findall(r"--- SKIP: (\S+)", text)
        if any(skipped != "TestBridgePhysinif/netfilter" for skipped in skips):
            raise RuntimeError(f"{name} skipped the required bridge check")
        netfilter[name] = not skips
        if name not in expected:
            required = {"unavailable"}
            if not legacy:
                required.update({"trace", "trace_xdp_frags"})
            if netfilter[name]:
                required.add("netfilter")
            passed = set(re.findall(r"--- PASS: TestBridgePhysinif/(\S+)", text))
            if required - passed:
                raise RuntimeError(f"{name} missing bridge checks: {required - passed}")
        print(f"{name}: {'detected' if name in expected else 'passed'}", flush=True)

    # Go overlay removes userspace identity propagation without editing the tree.
    source = root / "control/routing_input.go"
    text = source.read_text()
    old = "physinif: r.Physinif,"
    replacement = output / "routing_input.go"
    replacement.write_text(replace(text, old, "physinif: 0,", context="userspace propagation"))
    overlay = output / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(source): str(replacement)}}))
    run(["go", "test", "-overlay", str(overlay), "./control", "-run", "^TestDestinationRoutingPreservesIdentityAndUsesNewContext$"],
        "no-userspace-functional.log", "FAIL: TestDestinationRoutingPreservesIdentityAndUsesNewContext")
    print("no-userspace: detected", flush=True)

    samples = {}
    observer_samples = {}
    variants = [name for name in ("baseline" if args.baseline_source else "probe-read", "no-read", "full") if name in objects]
    for round_index in range(args.rounds):
        for name in variants[::1 if round_index % 2 == 0 else -1]:
            legacy = name == "baseline" and old_baseline
            pattern = "^BenchmarkBridgePhysinif$" + ("/^SYN$/^(no-metadata|netfilter)$" if legacy else "")
            text = run(test_command(name, "-test.run=^$", "-test.bench=" + pattern,
                                    f"-test.benchtime={args.benchtime}"), f"{name}-bench-{round_index}.log")
            found = set()
            for line in text.splitlines():
                if not line.startswith("BenchmarkBridgePhysinif/"):
                    continue
                metrics = {unit: float(number) for number, unit in
                           re.findall(r"([0-9.]+)\s+([\w-]+/(?:pkt|run))\b", line)}
                if "bpf-ns/pkt" in metrics:
                    scenario = re.sub(r"-\d+$", "", line.split()[0].removeprefix("BenchmarkBridgePhysinif/"))
                    samples.setdefault(name, {}).setdefault(scenario, []).append(metrics.pop("bpf-ns/pkt"))
                    for unit, value in metrics.items():
                        observer_samples.setdefault(name, {}).setdefault(scenario, {}).setdefault(unit, []).append(value)
                    found.add(scenario)
            required = {"SYN/no-metadata"}
            if netfilter[name]:
                required.add("SYN/netfilter")
            if not legacy:
                required.update({"SYN/trace", "TCP/established", "UDP/cache-hit"})
            if found != required:
                raise RuntimeError(f"missing benchmark samples: {name}: {text}")
    summary = {"kernel": os.uname().release, "cpu": cpu, "rounds": args.rounds,
               "samples_bpf_ns_per_packet": samples, "medians": medians(samples),
               "observer_samples": observer_samples, "observer_medians": medians(observer_samples)}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
