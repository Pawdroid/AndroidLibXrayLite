#!/usr/bin/env python3
"""Compile the actual Android Go/C helper against a host-only JNI table."""
import argparse
import os
from pathlib import Path
import shutil
import shlex
import subprocess
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--count", type=int, default=20)
parser.add_argument("--go", default="go")
parser.add_argument("--java-home", default=os.environ.get("JAVA_HOME"))
parser.add_argument("--race", action="store_true")
args = parser.parse_args()
root = Path(__file__).resolve().parents[1]
java_home = args.java_home or subprocess.check_output(["/usr/libexec/java_home"], text=True).strip()
java_include = Path(java_home) / "include"
platform_include = java_include / ("darwin" if os.uname().sysname == "Darwin" else "linux")
assert (java_include / "jni.h").is_file()
source = root / "third_party/gomobile/internal/mobileinit/ctx_android.go"
body = source.read_text()
assert body.count('#include <string.h>') == 1
body = body.replace('#include <string.h>', '#include <string.h>\n#include "mobileinit_jni_fixture.h"', 1)
body += '''
func resetFixture(failure, secondary, nonnull, pending, textKind, attached int) {
    C.fixture_reset(C.int(failure), C.int(secondary), C.int(nonnull), C.int(pending), C.int(textKind), C.int(attached))
    SetCurrentContext(C.fixture_vm(), 0)
}
func checkFixture(hadException int) { C.fixture_check_complete(C.int(hadException)) }
func fixtureDetached() int { return int(C.fixture_detached()) }
'''
with tempfile.TemporaryDirectory(prefix="mobileinit-jni-host-") as temporary:
    work = Path(temporary)
    (work / "go.mod").write_text("module mobileinit-host-test\n\ngo 1.26\n")
    (work / "ctx_host.go").write_text(body)
    shutil.copy2(root / "tests/mobileinit_jni_fixture.h", work / "mobileinit_jni_fixture.h")
    shutil.copy2(root / "tests/mobileinit_jni_host_test.go.in", work / "mobileinit_jni_host_test.go")
    environment = os.environ.copy()
    environment.update({
        "CGO_ENABLED": "1",
        "CGO_CFLAGS": shlex.join(["-std=c11", "-Wno-incompatible-pointer-types", "-I", str(java_include), "-I", str(platform_include)]),
        "GOTOOLCHAIN": "go1.26.8",
        "GOFLAGS": "-mod=readonly",
    })
    command = [args.go, "test", "-v", f"-count={args.count}", "-timeout=60s"]
    if args.race:
        command.append("-race")
    print(f"source={source}", flush=True)
    print(f"cases_per_repeat=36 repeats={args.count} race={args.race}", flush=True)
    subprocess.run(command, cwd=work, env=environment, check=True)
