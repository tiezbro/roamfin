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
NAMES=("worker","msroute","agent-v2","worker.plist","attestation.json","login-uid","binding-fingerprint","operation","helper-build")

class GenericInstall(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix="roamfin.generic.fixture.")
        self.addCleanup(self.tmp.cleanup)
        self.fs=pathlib.Path(self.tmp.name)
        for sub in ("Library/PrivilegedHelperTools","Library/LaunchDaemons","private/var/db","private/var/run","private/var/backups"):
            (self.fs/sub).mkdir(parents=True)
        self.candidate=self.fs/"candidate"
        self.candidate.mkdir(mode=0o700)
        shutil.copy(HERE/"generic-v1/worker.plist",self.candidate/"worker.plist")
        for filename,contents in {
            "worker":'#!/bin/sh\ncase "$1" in\n claim-install-owner-v1) tmp=$(mktemp "$TESTDIR/private/var/db/.owner.XXXXXXXX"); cat > "$tmp"; if ln "$tmp" "$TESTDIR/private/var/db/roamfin-install-v1.owner"; then rm "$tmp"; else rm "$tmp";exit 1;fi;;\n system-binding-fingerprint-v1) printf "%064d" 0;;\n verify-provision-v1) [ ! -f "$TESTDIR/identity-deny" ];;\n verify-legacy-idle-v1) [ ! -f "$TESTDIR/legacy-busy" ];;\n verify-upgrade-v1) [ ! -f "$TESTDIR/upgrade-deny" ];;\n verify-identity-v1) echo "$5" >> "$TESTDIR/identity-checks"; [ ! -f "$TESTDIR/identity-deny" ];;\n prepare-identity-commit-v1) printf "%064d" 1;;\n recover-identity-v1) [ "$4" = "$(printf "%064d" 1)" ] || exit 2; [ ! -f "$TESTDIR/uncertain" ] || exit 2; if [ -f "$TESTDIR/identity-committed" ];then echo next;else echo prior;fi;;\n commit-identity-v1) [ -f "$2" ] && [ -f "$TESTDIR/job" ] && [ ! -f "$TESTDIR/commit-deny" ] && echo "$3" > "$TESTDIR/identity-committed" || exit 1; [ ! -f "$TESTDIR/after-rename" ] || exit 9;;\n protocol-v1) printf \'%s\' \'{"protocol":1,"build":"fixture-build","statusLayout":"db-v1"}\';;\n prepare-rollback-v1) [ ! -f "$TESTDIR/deny-rollback-profile" ] || exit 1; printf \'%s\' \'{"uid":503,"protocol":1,"policyEpoch":3}\' > "$3"; printf "%064d" 0;;\n *) exit 1;;\nesac\n',
            "msroute":'#!/bin/sh\n[ "$1" = clear ] && [ ! -f "$TESTDIR/deny-clear" ] && rm -f "$TESTDIR/private/var/db/roamfin/msroute.ledger"\n',"agent-v2":"fixture only","attestation.json":'{"uid":503,"protocol":1,"policyEpoch":1}',
            "login-uid":"503","binding-fingerprint":"a"*64,"operation":"clean-install","helper-build":"fixture-build"
        }.items():
            path=self.candidate/filename
            path.write_text(contents)
            path.chmod(0o700 if filename=="worker" else 0o600)
        self.checksum()
        self.base=self.fs/"Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes"
        self.db=self.fs/"private/var/db/roamfin"
        self.status=self.fs/"private/var/db/roamfin-status"
        self.plist=self.fs/"Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist"
    def checksum(self):
        optional=("owner-helper","identity-change","migration-baseline","backup-id","upgrade-baseline",
                  "old-fingerprint","old-epoch","upgrade-postinstall")
        names=NAMES+tuple(name for name in optional if (self.candidate/name).exists())
        (self.candidate/"checksums").write_text("".join(
            f"{hashlib.sha256((self.candidate/n).read_bytes()).hexdigest()}  {n}\n" for n in names))
    def run_fixture(self,ok,operation="postinstall"):
        src=(HERE/"generic-v1"/operation).read_text()
        if operation!="rollback-generic":
            src=(HERE/"generic-v1/worker-service.sh").read_text()+src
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
sysctl(){ [ "$*" = "-n kern.bootsessionuuid" ] || return 2; echo fixture-boot; }
ps(){
  if [ "$*" = "-p $$ -o lstart=" ];then echo 'Thu Jan  1 00:00:00 2026'
  elif [ "$*" = "-p $$ -o command=" ];then echo '/bin/bash fixture'
  elif [ "$*" = "-p 424242 -o uid=,comm=" ];then
    # Legacy single-PID responses are adversarial inputs, never proof of exit.
    if [ -f "$TESTDIR/stop-pending" ] && [ -f "$TESTDIR/empty-success" ];then return 0;fi
    if [ -f "$TESTDIR/booted-out" ] && [ -f "$TESTDIR/reused" ];then echo '503 /bin/cat';return 0;fi
    if [ -f "$TESTDIR/stop-pending" ] || [ ! -f "$TESTDIR/job" ];then return 1;fi
    if [ -f "$TESTDIR/foreign-process" ];then echo '0 /unrelated';return 0;fi
    printf '0 %s/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin\n' "$TESTDIR"
  elif [ "$*" = "-Aww -o pid=,uid=,comm=" ];then
    local worker="$TESTDIR/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin"
    local mode=normal
    if [ -f "$TESTDIR/snapshot" ];then mode=$(cat "$TESTDIR/snapshot");fi
    if [ -f "$TESTDIR/booted-out" ] && [ -f "$TESTDIR/after-stop" ];then mode=$(cat "$TESTDIR/after-stop");fi
    [ "$mode" != empty ] || return 0
    [ "$mode" = no-init ] || echo '   1  0 /sbin/launchd'
    [ "$mode" = no-owner ] || echo "  $$  0 /bin/bash"
    echo '  322  503 /Applications/Other App/Contents/MacOS/Other App'
    case "$mode" in
      failed) return 1;;
      diagnostic) echo 'observation failed' >&2;return 0;;
      malformed) echo '123 bad /bin/cat';return 0;;
      duplicate) echo '322 503 /bin/cat';return 0;;
      truncated) echo '424242 0';return 0;;
      truncated-tail) printf '424242 0 /bin/cat';return 0;;
      foreign) echo '424242 503 /bin/cat';return 0;;
      wrong-uid) echo "424242 503 $worker";return 0;;
      hidden) echo '424242 0 (roamfin)';return 0;;
      other) echo "424243 0 $worker";return 0;;
      extra) echo "424243 0 $worker";;
      linger) echo "424242 0 $worker";return 0;;
      exiting) echo '424242 0 <defunct>';rm "$TESTDIR/after-stop";return 0;;
      short-exiting) echo '424242 0 (roamfin)';rm "$TESTDIR/after-stop";return 0;;
      gone) return 0;;
    esac
    if [ -f "$TESTDIR/booted-out" ] && [ -f "$TESTDIR/reused" ];then echo '424242 503 /bin/cat'
    elif [ -f "$TESTDIR/job" ] && [ ! -f "$TESTDIR/stop-pending" ] && [ ! -f "$TESTDIR/no-pid" ] && [ ! -f "$TESTDIR/old-no-pid-active" ];then
      if [ -f "$TESTDIR/foreign-process" ];then echo '424242 0 /unrelated';else echo "424242 0 $worker";fi
    fi
  else return 2;fi
}
mv(){ if [ "$1" = "$TESTDIR/private/var/db/roamfin" ] && [ -f "$TESTDIR/deny-move" ]; then return 1; fi; /bin/mv "$@"; }
launchctl(){
  printf '%s\n' "$*" >> "$TESTDIR/jobs"
  case "$1" in
    print)
      if [ "$2" = gui/503/io.github.tiezbro.roamfin.agent ]; then if [ -f "$TESTDIR/user-agent" ];then return 0;else return 113;fi;fi
      [ "$2" = system/io.github.tiezbro.roamfin.routes ] || return 77
      if [ -f "$TESTDIR/error-once" ];then rm "$TESTDIR/error-once";return 5;fi
      if [ -f "$TESTDIR/booted-out" ];then
        if [ -f "$TESTDIR/print-fails" ];then return 5;fi
        if [ -f "$TESTDIR/reappear" ];then rm "$TESTDIR/reappear";touch "$TESTDIR/job";return 113;fi
      fi
      if [ -f "$TESTDIR/unknown-worker-state" ];then return 5;fi
      if [ -f "$TESTDIR/stop-pending" ] && [ ! -f "$TESTDIR/stop-stuck" ];then
        n=$(cat "$TESTDIR/stop-pending");n=$((n-1))
        if [ "$n" -le 0 ];then rm -f "$TESTDIR/job" "$TESTDIR/stop-pending";else echo "$n" > "$TESTDIR/stop-pending";fi
      fi
      if [ -f "$TESTDIR/job" ];then
        echo "$2 = {"
        if [ -f "$TESTDIR/wrong-program" ];then echo 'program = /bin/false';echo '}';return 0;fi
        printf 'program = %s/Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes/roamfin\n' "$TESTDIR"
        if [ ! -f "$TESTDIR/no-pid" ] && [ ! -f "$TESTDIR/old-no-pid-active" ] && { [ ! -f "$TESTDIR/stop-pending" ] || [ -f "$TESTDIR/pid-lingers" ]; };then
          if [ -f "$TESTDIR/booted-out" ] && [ -f "$TESTDIR/new-pid" ];then echo 'pid = 424243';else echo 'pid = 424242';fi
        fi
        if [ -f "$TESTDIR/bad-field" ];then cat "$TESTDIR/bad-field";fi
        echo '}'
      else return 113;fi;;
    bootstrap)
      rm -f "$TESTDIR/booted-out"
      if grep -q worker-v1 "$3"; then
      owner="$TESTDIR/private/var/db/roamfin-install-v1.lock/owner"
      if [ -f "$owner" ];then cp "$owner" "$TESTDIR/owner-observed";fi
      [ ! -f "$TESTDIR/deny" ] || return 1
      touch "$TESTDIR/job"
      rm -f "$TESTDIR/old-no-pid-active"
      status_dir="$TESTDIR/private/var/db/roamfin-status"
      if [ ! -d "$status_dir" ]; then status_dir="$TESTDIR/private/var/run/roamfin"; fi
      state=observing
      if [ -f "$TESTDIR/stopped" ]; then state=stopped; fi
      if [ ! -f "$TESTDIR/no-status" ]; then printf '{"protocol":1,"bindingFingerprint":"%s","epoch":%s,"build":"%s","state":"%s"}' "$(cat "$TESTDIR/candidate/binding-fingerprint")" "$(/usr/bin/plutil -extract policyEpoch raw -o - "$TESTDIR/candidate/attestation.json")" "$(cat "$TESTDIR/candidate/helper-build")" "$state" > "$status_dir/worker-status-v1.json"; fi
      else
        [ ! -f "$TESTDIR/deny-old" ] || return 1
        touch "$TESTDIR/job"
        if [ -f "$TESTDIR/old-no-pid" ]; then touch "$TESTDIR/old-no-pid-active"; fi
      fi
      ;;
    bootout)
      [ "$2" = system/io.github.tiezbro.roamfin.routes ] || return 77
      [ ! -f "$TESTDIR/bootout-fails" ] || return 5
      touch "$TESTDIR/booted-out"
      if [ -f "$TESTDIR/delay-stop" ] || [ -f "$TESTDIR/stop-stuck" ];then echo 3 > "$TESTDIR/stop-pending";else rm -f "$TESTDIR/job";fi;;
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
        self.assertFalse((self.fs/"private/var/db/roamfin-install-v1.lock").exists())
        self.assertFalse((self.fs/"private/var/db/roamfin-install-v1.owner").exists())
        owner=dict(line.split("=",1) for line in (self.fs/"owner-observed").read_text().splitlines())
        self.assertTrue(owner["pid"].isdigit() and owner["start"] and owner["command"] and owner["boot"])
        self.assertEqual(owner["operation"],"clean-install")
        self.assertEqual(owner["binding"],"a"*64)
        self.assertEqual(owner["build"],"fixture-build")
    def test_clean_refuses_configured_but_unloaded_agent(self):
        (self.fs/"legacy-busy").touch()
        self.run_fixture(False)
        self.assert_clean()
        self.assertNotIn("bootstrap",(self.fs/"jobs").read_text())
        self.assertFalse((self.fs/"private/var/db/roamfin-install-v1.owner").exists())
    def test_clean_install_with_group_writable_run_dir(self):
        (self.fs/"private/var/run").chmod(0o775)
        self.run_fixture(True)
        self.assertTrue((self.status/"worker-status-v1.json").exists())
        self.assertFalse((self.fs/"private/var/run/roamfin").exists())
        self.run_fixture(True,"uninstall")
        self.assert_clean()
    def test_stable_owner_without_directory_blocks_new_install(self):
        marker=self.fs/"private/var/db/roamfin-install-v1.owner"
        marker.write_text("already claimed")
        self.run_fixture(False)
        self.assertFalse(self.base.exists())
        self.assertFalse(self.db.exists())
        self.assertEqual(marker.read_text(),"already claimed")
    def test_maintenance_refuses_stable_owner(self):
        self.run_fixture(True)
        marker=self.fs/"private/var/db/roamfin-install-v1.owner"
        marker.write_text("pending recovery")
        self.run_fixture(False,"uninstall")
        self.assertTrue((self.base/"roamfin").exists() and (self.fs/"job").exists())
        self.assertEqual(marker.read_text(),"pending recovery")
    def test_refuse_ambiguous_or_old_lock(self):
        (self.fs/"private/var/run/roamfin-install-v1.lock").mkdir()
        self.run_fixture(False)
        self.assert_clean()
        (self.fs/"private/var/run/roamfin-install-v1.lock").rmdir()
        (self.fs/"private/var/run/roamfin").mkdir()
        self.run_fixture(False)
        self.assertFalse(self.base.exists())
    def test_bootstrap_failure_and_missing_runtime(self):
        for marker in ("deny","no-status"):
            flag=self.fs/marker;flag.touch()
            self.run_fixture(False);self.assert_clean();flag.unlink()
    def test_registered_worker_without_pid_rolls_back(self):
        (self.fs/"no-pid").touch()
        self.run_fixture(False)
        self.assert_clean()
    def test_stopped_worker_status_rolls_back(self):
        (self.fs/"stopped").touch()
        self.run_fixture(False)
        self.assert_clean()
    def test_replaced_process_never_commits_or_stops_other_job(self):
        (self.fs/"foreign-process").touch()
        self.run_fixture(False)
        self.assertNotIn("bootout",(self.fs/"jobs").read_text())
        self.assertTrue((self.fs/"job").exists())
        self.assertTrue((self.fs/"private/var/db/roamfin-install-v1.owner").exists())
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


    def test_uninstall_archive_and_user_data(self):
        self.run_fixture(True)
        user=self.fs/"personal-profile";user.write_text("keep")
        self.run_fixture(True,"uninstall")
        self.assert_clean()
        backups=list((self.fs/"private/var/backups").glob("roamfin-v1.*"))
        self.assertEqual(len(backups),1)
        self.assertTrue((backups[0]/"tools/roamfin").exists())
        self.assertTrue((backups[0]/"state/attestation-v1.json").exists())
        self.assertEqual(user.read_text(),"keep")

    def test_uninstall_waits_for_delayed_launchd_removal(self):
        self.run_fixture(True)
        (self.fs/"delay-stop").touch()
        self.run_fixture(True,"uninstall")
        self.assert_clean()

    def test_uninstall_tolerates_stale_original_pid_until_unregister(self):
        self.run_fixture(True)
        (self.fs/"delay-stop").touch()
        (self.fs/"pid-lingers").touch()
        self.run_fixture(True,"uninstall")
        self.assert_clean()

    def assert_guarded(self,operation="uninstall",bootouts=0):
        ledger=self.db/"msroute.ledger"
        ledger.write_text("owned")
        (self.fs/"jobs").write_text("")
        result=self.run_fixture(False,operation)
        self.assertIn("guard retained",result.stderr)
        self.assertEqual((self.fs/"jobs").read_text().count("bootout"),bootouts)
        self.assertNotIn("bootstrap",(self.fs/"jobs").read_text())
        self.assertEqual(ledger.read_text(),"owned")
        self.assertTrue((self.base/"roamfin").exists() and self.status.exists() and self.plist.exists())
        self.assertTrue((self.fs/"private/var/db/roamfin-install-v1.lock/owner").exists())
        self.assertTrue((self.fs/"private/var/db/roamfin-install-v1.owner").exists())

    def test_uninstall_unknown_snapshot_retains_guard(self):
        for mode in ("failed","empty","no-init","no-owner","diagnostic","malformed","duplicate",
                     "truncated","truncated-tail","wrong-uid","foreign","extra","hidden"):
            with self.subTest(mode=mode):
                case=GenericInstall()
                case.setUp()
                try:
                    case.run_fixture(True)
                    (case.fs/"snapshot").write_text(mode)
                    case.assert_guarded()
                finally:
                    case.doCleanups()

    def test_upgrade_absent_registration_does_not_hide_another_worker(self):
        self.prepare_generic_upgrade()
        (self.fs/"job").unlink()
        (self.fs/"snapshot").write_text("other")
        self.assert_guarded("postinstall")

    def test_uninstall_initially_absent_does_not_restart_on_archive_failure(self):
        self.run_fixture(True)
        (self.fs/"job").unlink()
        (self.fs/"deny-move").touch()
        (self.fs/"jobs").write_text("")
        self.run_fixture(False,"uninstall")
        self.assertNotIn("bootstrap",(self.fs/"jobs").read_text())
        self.assertFalse((self.fs/"private/var/db/roamfin-install-v1.owner").exists())

    def test_rollback_no_registered_pid_with_live_worker(self):
        archive=self.migrated()
        (self.fs/"no-pid").touch()
        (self.fs/"snapshot").write_text("other")
        self.assert_guarded("rollback")
        self.assertTrue((archive/"tools/roamfin").exists())

    def test_uninstall_reused_pid_after_removal(self):
        self.run_fixture(True)
        (self.fs/"reused").touch()
        self.run_fixture(True,"uninstall")
        self.assert_clean()

    def test_uninstall_rechecks_exiting_pid(self):
        self.run_fixture(True)
        (self.fs/"after-stop").write_text("exiting")
        self.run_fixture(True,"uninstall")
        self.assertFalse((self.fs/"after-stop").exists())
        self.assert_clean()

    def test_uninstall_rechecks_short_exiting_worker(self):
        self.run_fixture(True)
        (self.fs/"after-stop").write_text("short-exiting")
        self.run_fixture(True,"uninstall")
        self.assertFalse((self.fs/"after-stop").exists())
        self.assert_clean()

    def test_uninstall_uncertain_after_bootout(self):
        for mode in ("other","failed","linger","hidden","wrong-uid"):
            with self.subTest(mode=mode):
                case=GenericInstall()
                case.setUp()
                try:
                    case.run_fixture(True)
                    (case.fs/"after-stop").write_text(mode)
                    case.assert_guarded(bootouts=1)
                finally:
                    case.doCleanups()

    def test_uninstall_registration_failures(self):
        for flag,count in (("wrong-program",0),("error-once",0),("bootout-fails",1),
                           ("new-pid",1),("print-fails",1),("reappear",1)):
            with self.subTest(flag=flag):
                case=GenericInstall()
                case.setUp()
                try:
                    case.run_fixture(True)
                    (case.fs/flag).touch()
                    if flag=="error-once": (case.fs/"job").unlink()
                    if flag=="new-pid":
                        (case.fs/"delay-stop").touch()
                        (case.fs/"pid-lingers").touch()
                    case.assert_guarded(bootouts=count)
                finally:
                    case.doCleanups()

    def test_uninstall_duplicate_pid(self):
        self.run_fixture(True)
        (self.fs/"bad-field").write_text("pid = 424243\n")
        self.assert_guarded()

    def test_uninstall_invalid_pid(self):
        self.run_fixture(True)
        (self.fs/"no-pid").touch()
        (self.fs/"bad-field").write_text("pid = 0\n")
        self.assert_guarded()

    def test_uninstall_refuses_live_worker_after_bounded_stop(self):
        self.run_fixture(True)
        (self.fs/"stop-stuck").touch()
        self.run_fixture(False,"uninstall")
        self.assertTrue(self.base.exists() and self.db.exists() and self.plist.exists())
        self.assertTrue((self.fs/"job").exists())
        self.assertTrue((self.fs/"private/var/db/roamfin-install-v1.lock").exists())
        owner=(self.fs/"private/var/db/roamfin-install-v1.owner").read_text()
        self.assertIn("operation=uninstall-generic",owner)

    def test_uninstall_refuses_unknown_launchd_state(self):
        self.run_fixture(True)
        (self.fs/"unknown-worker-state").touch()
        self.run_fixture(False,"uninstall")
        self.assertTrue(self.base.exists() and self.db.exists() and self.plist.exists())

    def test_uninstall_refuses_active_or_changed_installation(self):
        self.run_fixture(True)
        (self.fs/"user-agent").touch()
        self.run_fixture(False,"uninstall")
        (self.fs/"user-agent").unlink()
        (self.base/"roamfin").write_text("changed")
        self.run_fixture(False,"uninstall")
        self.assertEqual((self.base/"roamfin").read_text(),"changed")
        self.assertTrue((self.fs/"job").exists())

    def test_uninstall_failed_archive_restores_original(self):
        self.run_fixture(True)
        (self.fs/"deny-move").touch()
        self.run_fixture(False,"uninstall")
        self.assertTrue(self.base.exists())
        self.assertTrue(self.db.exists())
        self.assertTrue(self.plist.exists())
        self.assertTrue((self.fs/"job").exists())


    def legacy(self):
        self.base.mkdir(mode=0o755)
        (self.base/"roamfin").write_text("old worker bytes")
        (self.base/"msroute").write_text("old route bytes")
        self.db.mkdir(mode=0o700)
        (self.db/"attested").touch()
        # Use the actual legacy packaging input, not the new app's expected copy.
        shutil.copy(HERE.parents[1]/"mac/worker.plist",self.plist)
        self.assertEqual(self.plist.read_bytes(),(HERE/"generic-v1/legacy-worker.plist").read_bytes())
        (self.fs/"job").touch()
        (self.candidate/"operation").write_text("migrate-site")
        (self.candidate/"migration-baseline").write_text("".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {name}\n"
            for name,path in (("worker",self.base/"roamfin"),("msroute",self.base/"msroute"),("worker.plist",self.plist))))
        self.checksum()

    def test_legacy_migration_archive(self):
        self.legacy()
        self.run_fixture(True)
        archives=list((self.fs/"private/var/backups").glob("roamfin-legacy.*"))
        self.assertEqual(len(archives),1)
        self.assertEqual((archives[0]/"tools/roamfin").read_text(),"old worker bytes")
        self.assertTrue((archives[0]/"state/attested").exists())
        self.assertTrue((self.db/"attestation-v1.json").exists())

    def test_legacy_migration_rollback(self):
        self.legacy()
        (self.fs/"deny").touch()
        self.run_fixture(False)
        self.assertEqual((self.base/"roamfin").read_text(),"old worker bytes")
        self.assertTrue((self.db/"attested").exists())
        self.assertTrue((self.fs/"job").exists())
        self.assertFalse(self.status.exists())

    def test_legacy_migration_refuses_busy_or_changed(self):
        self.legacy()
        (self.fs/"legacy-busy").touch()
        self.run_fixture(False)
        self.assertEqual((self.base/"roamfin").read_text(),"old worker bytes")
        (self.fs/"legacy-busy").unlink()
        (self.base/"roamfin").write_text("changed")
        self.run_fixture(False)
        self.assertEqual((self.base/"roamfin").read_text(),"changed")
        self.assertTrue((self.fs/"job").exists())


    def migrated(self):
        self.legacy()
        self.run_fixture(True)
        archive=next((self.fs/"private/var/backups").glob("roamfin-legacy.*"))
        (self.candidate/"backup-id").write_text(archive.name)
        self.checksum()
        return archive

    def test_post_success_rollback(self):
        archive=self.migrated()
        self.run_fixture(True,"rollback")
        self.assertEqual((self.base/"roamfin").read_text(),"old worker bytes")
        self.assertTrue((self.db/"attested").exists())
        self.assertFalse(self.status.exists())
        self.assertFalse(archive.exists())
        self.assertTrue(list((self.fs/"private/var/backups").glob("roamfin-v1.rollback.*")))
        self.assertTrue((self.fs/"job").exists())

    def test_registered_but_not_running_legacy_rollback_reinstates_generic(self):
        archive=self.migrated()
        (self.fs/"old-no-pid").touch()
        self.run_fixture(False,"rollback")
        self.assertTrue((self.db/"attestation-v1.json").exists())
        self.assertTrue((archive/"tools/roamfin").exists())
        self.assertTrue((self.fs/"job").exists())
        self.assertFalse((self.fs/"old-no-pid-active").exists())

    def test_post_success_rollback_failure_reinstates_generic(self):
        archive=self.migrated()
        (self.fs/"deny-old").touch()
        self.run_fixture(False,"rollback")
        self.assertTrue((self.db/"attestation-v1.json").exists())
        self.assertTrue(self.status.exists())
        self.assertTrue((archive/"tools").exists())
        self.assertTrue((self.fs/"job").exists())

    def prepare_generic_upgrade(self,old_layout=False):
        self.run_fixture(True)
        if old_layout:
            legacy=self.fs/"private/var/run/roamfin"
            self.status.rename(legacy)
            path=self.base/"roamfin"
            path.write_text(path.read_text().replace(',"statusLayout":"db-v1"',''))
        prior={"worker":self.base/"roamfin","msroute":self.base/"msroute","agent-v2":self.base/"agent-v2","worker.plist":self.plist}
        (self.candidate/"upgrade-baseline").write_text("".join(hashlib.sha256(f.read_bytes()).hexdigest()+"  "+name+"\n" for name,f in prior.items()))
        (self.candidate/"old-fingerprint").write_text("a"*64)
        (self.candidate/"old-epoch").write_text("1")
        (self.candidate/"operation").write_text("upgrade-generic")
        (self.candidate/"attestation.json").write_text('{"uid":503,"protocol":1,"policyEpoch":2}')
        (self.candidate/"binding-fingerprint").write_text("b"*64)
        (self.candidate/"helper-build").write_text("fixture-build-2")
        self.checksum()

    def test_staged_identity_switch_only_after_worker_response(self):
        self.prepare_generic_upgrade()
        (self.candidate/"identity-change").write_text("4"*64)
        self.checksum()
        (self.fs/"no-status").touch()
        self.run_fixture(False)
        self.assertFalse((self.fs/"identity-committed").exists())
        self.assertEqual(json.loads((self.db/"attestation-v1.json").read_text())["policyEpoch"],1)
        self.assertEqual((self.fs/"identity-checks").read_text().splitlines(),["4"*64]*2)
        (self.fs/"no-status").unlink()
        self.run_fixture(True)
        self.assertEqual((self.fs/"identity-committed").read_text().strip(),"4"*64)

    def test_staged_identity_rollback_uses_current_helper_for_old_worker(self):
        self.prepare_generic_upgrade()
        worker=self.candidate/"worker"
        shutil.copy(worker,self.candidate/"owner-helper")
        # Historical binaries lack the new identity operations and cannot
        # validate a staged profile through the old active-file preflight.
        worker.write_text(worker.read_text().replace("verify-provision-v1)", "disabled-provision)")
                          .replace("verify-identity-v1)", "disabled-check)")
                          .replace("commit-identity-v1)", "disabled-commit)"))
        (self.candidate/"identity-change").write_text("rollback")
        self.checksum()
        self.run_fixture(True)
        self.assertEqual((self.fs/"identity-checks").read_text().splitlines(),["rollback"]*2)
        self.assertEqual((self.fs/"identity-committed").read_text().strip(),"rollback")

    def test_staged_identity_rejects_substitution_and_restores_on_commit_failure(self):
        self.prepare_generic_upgrade()
        marker=self.candidate/"identity-change"
        marker.write_text("4"*64)
        self.checksum()
        marker.write_text("5"*64)
        self.run_fixture(False)
        self.assertFalse((self.fs/"identity-checks").exists())
        self.checksum()
        (self.fs/"commit-deny").touch()
        self.run_fixture(False)
        self.assertFalse((self.fs/"identity-committed").exists())
        self.assertEqual(json.loads((self.db/"attestation-v1.json").read_text())["policyEpoch"],1)
        self.assertTrue((self.fs/"job").exists())

    def test_interrupted_identity_after_rename_keeps_successor(self):
        self.prepare_generic_upgrade()
        (self.candidate/"identity-change").write_text("4"*64)
        self.checksum()
        (self.fs/"after-rename").touch()
        self.run_fixture(True)
        self.assertEqual(json.loads((self.db/"attestation-v1.json").read_text())["policyEpoch"],2)
        self.assertTrue((self.fs/"job").exists())
        self.assertFalse((self.fs/"private/var/db/roamfin-install-v1.owner").exists())

    def test_unknown_identity_outcome_retains_guard(self):
        self.prepare_generic_upgrade()
        (self.candidate/"identity-change").write_text("4"*64)
        self.checksum()
        (self.fs/"commit-deny").touch()
        (self.fs/"uncertain").touch()
        self.run_fixture(False)
        self.assertTrue((self.fs/"private/var/db/roamfin-install-v1.owner").exists())
        self.assertEqual(json.loads((self.db/"attestation-v1.json").read_text())["policyEpoch"],2)
        self.assertTrue(list((self.fs/"private/var/backups").glob("*/state/attestation-v1.json")))

    def test_upgrade_from_trusted_run_layout(self):
        self.prepare_generic_upgrade(old_layout=True)
        self.run_fixture(True)
        self.assertTrue((self.status/"worker-status-v1.json").exists())
        self.assertFalse((self.fs/"private/var/run/roamfin").exists())
        archives=list((self.fs/"private/var/backups").glob("roamfin-v1-upgrade.*"))
        self.assertEqual(len(archives),1)
        self.assertTrue((archives[0]/"status/worker-status-v1.json").exists())
    def test_upgrade_old_layout_failure_restores_exact_path(self):
        self.prepare_generic_upgrade(old_layout=True)
        (self.fs/"no-status").touch()
        self.run_fixture(False)
        self.assertTrue((self.fs/"private/var/run/roamfin/worker-status-v1.json").exists())
        self.assertFalse(self.status.exists())
        self.assertTrue((self.fs/"job").exists())
    def test_upgrade_from_untrusted_run_parent_refused(self):
        self.prepare_generic_upgrade(old_layout=True)
        (self.fs/"private/var/run").chmod(0o775)
        self.run_fixture(False)
        self.assertTrue((self.fs/"private/var/run/roamfin/worker-status-v1.json").exists())
        self.assertFalse(self.status.exists())
        self.assertTrue((self.fs/"job").exists())
    def test_upgrade_exited_pid_empty_success_during_unregister(self):
        self.prepare_generic_upgrade()
        for marker in ("delay-stop","pid-lingers","empty-success"):
            (self.fs/marker).touch()
        self.run_fixture(True)
        self.assertEqual(json.loads((self.status/"worker-status-v1.json").read_text())["epoch"],2)

    def test_generic_upgrade_archives_previous_epoch(self):
        self.prepare_generic_upgrade()
        self.run_fixture(True)
        self.assertEqual(json.loads((self.status/"worker-status-v1.json").read_text())["epoch"],2)
        backups=list((self.fs/"private/var/backups").glob("roamfin-v1-upgrade.*"))
        self.assertEqual(len(backups),1)
        self.assertEqual(json.loads((backups[0]/"status/worker-status-v1.json").read_text())["epoch"],1)

    def test_generic_upgrade_tamper_and_runtime_failure(self):
        self.prepare_generic_upgrade()
        (self.fs/"upgrade-deny").touch()
        self.run_fixture(False)
        self.assertEqual(json.loads((self.status/"worker-status-v1.json").read_text())["epoch"],1)
        (self.fs/"upgrade-deny").unlink()
        (self.fs/"no-status").touch()
        self.run_fixture(False)
        self.assertEqual(json.loads((self.status/"worker-status-v1.json").read_text())["epoch"],1)
        self.assertTrue((self.fs/"job").exists())

    def test_generic_post_success_rollback_prepares_fresh_epoch(self):
        self.prepare_generic_upgrade()
        self.run_fixture(True)
        backup=next((self.fs/"private/var/backups").glob("roamfin-v1-upgrade.*"))
        (self.candidate/"backup-id").write_text(backup.name)
        # Nested install is a non-mutating stub; the upgrade script is
        # exercised separately with fake launchd and filesystem commands.
        stub=self.candidate/"upgrade-postinstall"
        stub.write_text('#!/bin/sh\ncd "$(dirname "$0")"\n[ "$(cat operation)" = upgrade-generic ] && [ "$(cat old-epoch)" = 2 ] && [ "$(cat helper-build)" = fixture-build ] && [ "$(/usr/bin/plutil -extract policyEpoch raw -o - attestation.json)" = 3 ] && touch "$TESTDIR/rollback-stage-verified"\n')
        stub.chmod(0o700)
        self.checksum()
        self.run_fixture(True,"rollback-generic")
        self.assertTrue((self.fs/"rollback-stage-verified").exists())
        self.assertTrue((backup/"tools/roamfin").exists())
        (self.fs/"rollback-stage-verified").unlink()
        (self.fs/"deny-rollback-profile").touch()
        self.run_fixture(False,"rollback-generic")
        self.assertFalse((self.fs/"rollback-stage-verified").exists())
        self.assertTrue(self.base.exists())

if __name__=="__main__":unittest.main()
