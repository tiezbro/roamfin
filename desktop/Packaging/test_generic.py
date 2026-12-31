"""Exercise generic installation scripts in a synthetic filesystem only.
All privileged commands and the candidate worker are replaced with local stubs.
"""
import hashlib
import json
import pathlib
import re
import shutil
import subprocess as sp
import tempfile
import unittest

HERE=pathlib.Path(__file__).resolve().parent
NAMES=("worker","msroute","agent-v2","worker.plist","attestation.json","login-uid","binding-fingerprint")

class GenericInstall(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="roamfin.generic.fixture.")
        self.addCleanup(self.tmp.cleanup)
        self.fs=pathlib.Path(self.tmp.name)
        for sub in ("Library/PrivilegedHelperTools","Library/LaunchDaemons","private/var/db","private/var/run"):
            (self.fs/sub).mkdir(parents=True)
        self.candidate=self.fs/"candidate"
        self.candidate.mkdir(mode=0o700)
        shutil.copy(HERE/"generic-v1/worker.plist",self.candidate/"worker.plist")
        for filename,contents in {
            "worker":'#!/bin/sh\n[ "$1" = verify-provision-v1 ] && [ ! -f "$TESTDIR/identity-deny" ]\n',
            "msroute":"fixture only","agent-v2":"fixture only","attestation.json":"{}",
            "login-uid":"503","binding-fingerprint":"a"*64
        }.items():
            path=self.candidate/filename
            path.write_text(contents)
            path.chmod(0o700 if filename=="worker" else 0o600)
        self.checksum()
        self.base=self.fs/"Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes"
        self.db=self.fs/"private/var/db/roamfin"
        self.status=self.fs/"private/var/run/roamfin"
        self.plist=self.fs/"Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist"
    def checksum(self):
        (self.candidate/"checksums").write_text("".join(
            f"{hashlib.sha256((self.candidate/n).read_bytes()).hexdigest()}  {n}\n" for n in NAMES))
    def run_fixture(self,ok):
        src=(HERE/"generic-v1/postinstall").read_text()
        self.assertNotRegex(src,r"\b(sudo|installer|tailscale|ssh)\s")
        self.assertNotIn("/bin/launchctl",src)
        for path in ("/Library","/private"):
            src=re.sub(r"(?<=[=\s])"+path+r"(?=[/\s;])",str(self.fs)+path,src)
        self.assertNotRegex(src,r"(?<=[=\s])/(Library|private)(?=[/\s;])")
        src=src.replace('source_dir=$(cd -P "$(dirname "$0")" && pwd -P)',f'source_dir="{self.candidate}"')
        prelude=r'''
id(){ echo 0; }
stat(){ if [ "$2" = "%u" ]; then if [ "$3" = /dev/console ]; then echo 503; else echo 0; fi; else /usr/bin/stat "$@"; fi; }
install(){ shift 4; /usr/bin/install "$@"; }
sleep(){ :; }
launchctl(){
  printf '%s\n' "$*" >> "$TESTDIR/jobs"
  case "$1" in
    print)
      if [ "$2" = gui/503/io.github.tiezbro.roamfin.agent ]; then [ -f "$TESTDIR/user-agent" ]; return; fi
      [ -f "$TESTDIR/job" ];;
    bootstrap)
      [ ! -f "$TESTDIR/deny" ] || return 1
      touch "$TESTDIR/job"
      if [ ! -f "$TESTDIR/no-status" ]; then printf '{"protocol":1,"bindingFingerprint":"%s"}' "$(cat "$TESTDIR/candidate/binding-fingerprint")" > "$TESTDIR/private/var/run/roamfin/worker-status-v1.json"; fi
      ;;
    bootout) rm -f "$TESTDIR/job";;
    *) exit 77;;
  esac
}
'''
        script=self.fs/"fixture"
        script.write_text(prelude+"\n"+src)
        env={"TESTDIR":str(self.fs),"PATH":"/usr/bin:/bin:/usr/sbin:/sbin"}
        result=sp.run(["/bin/bash",script,"test.pkg","/","/"],cwd=self.fs,env=env,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode==0,ok,result.stdout+result.stderr)
        return result
    def assert_clean(self):
        for path in (self.base,self.db,self.status,self.plist,self.fs/"job"):
            self.assertFalse(path.exists(),path)
    def test_clean_success(self):
        self.run_fixture(True)
        self.assertEqual((self.base/"roamfin").read_bytes(),(self.candidate/"worker").read_bytes())
        self.assertTrue((self.status/"worker-status-v1.json").exists())
        self.assertTrue((self.db/"attestation-v1.json").exists())
        self.assertFalse((self.fs/"private/var/run/roamfin-install-v1.lock").exists())
    def test_bootstrap_failure_and_missing_runtime(self):
        for marker in ("deny","no-status"):
            flag=self.fs/marker;flag.touch()
            self.run_fixture(False);self.assert_clean();flag.unlink()
    def test_legacy_preserved_and_identity_failure(self):
        self.base.mkdir();sentinel=self.base/"do-not-touch";sentinel.write_text("legacy")
        self.run_fixture(False)
        self.assertEqual(sentinel.read_text(),"legacy")
        shutil.rmtree(self.base)
        (self.fs/"identity-deny").touch()
        self.run_fixture(False);self.assert_clean()
    def test_tampered_artifact_rejected(self):
        (self.candidate/"worker").write_text("bad")
        self.run_fixture(False);self.assert_clean()

if __name__=="__main__":unittest.main()
