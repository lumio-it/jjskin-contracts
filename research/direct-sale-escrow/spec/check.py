"""Check the single-offer model and expected liveness limits using the pinned TLC jar."""

import hashlib
import os
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OUT = HERE / "output"
JAR = Path(
    os.environ.get("TLA2TOOLS_JAR", ROOT / ".local/specula/vendor/lib/tla2tools.jar")
).resolve()


def run(name, expected_violation=None):
    log = OUT / (name + ".log")
    cmd = [
        "java",
        "-Xmx1g",
        "-XX:+UseParallelGC",
        "-cp",
        str(JAR),
        "tlc2.TLC",
        "-workers",
        "2",
        "-fp",
        "2",
        "-noGenerateSpecTE",
        "-config",
        str(HERE / (name + ".cfg")),
        "-metadir",
        str(OUT / ("states-" + name)),
    ]
    module = "R7" if name.startswith("R7") else "SteamEscrow"
    if name == "R7":
        cmd.extend(["-dump", "r7-reachable"])
    if name == "SteamEscrow":
        cmd.extend(["-dump", "reachable"])
    with log.open("w") as stream:
        result = subprocess.run(
            cmd + [str(HERE / (module + ".tla"))],
            cwd=OUT,
            check=False,
            stdout=stream,
            stderr=subprocess.STDOUT,
            timeout=1800,
        )
    report = log.read_text()
    if expected_violation:
        if (
            result.returncode
            and f"Temporal property {expected_violation} was violated." in report
            and 'steam = "Delivered"' in report
            and 'chain = "Bound"' in report
        ):
            print(name, "expected liveness counterexample", log.name)
            return
    elif (
        result.returncode == 0
        and "Model checking completed. No error has been found." in report
    ):
        print(
            name,
            re.search(
                r"[\d,]+ states generated, [\d,]+ distinct states found.*", report
            )[0],
        )
        return
    raise SystemExit(f"{name} unexpected result, see {log}")


def coverage(dump="reachable.dump", epochs=(None,)):
    states = []
    overlap = False
    for row in (OUT / dump).read_text().split("State ")[1:]:
        state = dict(re.findall(r'^/\\ (\w+) = "?(\w+)"?$', row, re.MULTILINE))
        states.append(state)
        if state.get("epoch") == "2" and state["chain"] == "Bound":
            grants = re.findall(r"^/\\ (?:buyer|seller)Grants = (.*)$", row, re.MULTILINE)
            overlap |= len(grants) == 2 and all(
                '<<"A", "B", 0>>' in g and '<<"A", "B", 2>>' in g for g in grants
            )
    if 2 in epochs and not overlap:
        raise SystemExit("Missing concurrent old and current grants on return to A")
    for epoch in epochs:
        rows = [s for s in states if epoch is None or s["epoch"] == str(epoch)]
        check_paths(rows, dump, epoch)


def check_paths(states, dump, epoch):
    reasons = {(s["steam"], s["chain"]) for s in states if s["reason"] == "Evidence"}
    expected = {("Delivered", "Released")} | {
        (status, "Refunded")
        for status in ("Cancelled", "Declined", "GuardCancelled", "Expired", "Reversed")
    }
    joint = {
        s["chain"]
        for s in states
        if s["reason"] == "Joint" and s["steam"] == "Protected"
    }
    if reasons != expected or joint != {"Released", "Refunded"}:
        raise SystemExit("Missing or unexpected resolution paths")
    print(dump, epoch, "Reached all six evidence paths and both joint exits during protection.")


if __name__ == "__main__":
    if (
        hashlib.sha256(JAR.read_bytes()).hexdigest()
        != "e20447644bfabd29d6bd0fc2c0eb1473fb301c1a0e4dfe1961938ce5a191edbf"
    ):
        raise SystemExit("Unexpected TLC jar")
    OUT.mkdir(exist_ok=True)
    run("SteamEscrow")
    coverage()
    run("Progress")
    run("NoReader", "OutageProgress")
    run("NoSender", "SenderProgress")
    run("R7")
    run("R7Progress")
    run("R7NoVersion", "VersionProgress")
    coverage("r7-reachable.dump", range(4))
