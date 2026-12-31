"""Artifact checks + offline branch tests, restricted to an unprivileged temporary filesystem.
Never calls installer, sudo, launchctl or either network executable.
"""
import hashlib
import os
import pathlib
import plistlib
import re
import shutil
import subprocess as sp
import tempfile
import unittest
from xml.etree import ElementTree as ET

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
HELPER = 'Library/PrivilegedHelperTools/io.github.tiezbro.roamfin.routes'
PLIST = 'Library/LaunchDaemons/io.github.tiezbro.roamfin.routes.plist'
SESSION = 'Users/roamfin-example/.local/state/roamfin/auto'
DB = 'private/var/db/roamfin'


def run(*args, **kw):
    return sp.run(args, capture_output=True, text=True, timeout=45, check=True, **kw)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Packaging(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.getuid():
            raise RuntimeError('Requires non-root account')
        cls.version = plistlib.loads((HERE.parent/'Resources/Info.plist').read_bytes())['CFBundleShortVersionString']
        cls.tmp = tempfile.TemporaryDirectory(prefix='roamfin.pkg.test.')
        cls.home = pathlib.Path(cls.tmp.name)
        cls.app = cls.home / 'Roamfin.app'
        mac = cls.app / 'Contents/MacOS'
        mac.mkdir(parents=True)
        (mac / 'Roamfin').write_text('dummy fixture')
        (mac / 'Roamfin').chmod(0o755)
        (cls.app / 'Contents/Info.plist').write_bytes(plistlib.dumps(dict(
            CFBundleIdentifier='io.github.tiezbro.roamfin', CFBundlePackageType='APPL',
            CFBundleVersion='1', CFBundleShortVersionString=cls.version, CFBundleExecutable='Roamfin')))
        resources = cls.app / 'Contents/Resources'
        resources.mkdir()
        shutil.copyfile(HERE.parent/'build'/cls.version/'optional/helpers.sha256',resources/'helpers.sha256')
        cls.archives = {}
        for mode, script, args in [('pkg', 'pkg', [cls.app]), ('site-pkg', 'pkg', ['--legacy-site', cls.app]),
                                   ('helper', 'helper', []), ('uninstall', 'uninstall', [])]:
            pkg = cls.home / f'{mode}.pkg'
            run(HERE / f'build-{script}.sh', *args, pkg)
            dest = cls.home / f'expanded-{mode}'
            run('/usr/sbin/pkgutil', '--expand-full', pkg, dest)
            cls.archives[mode] = dest

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        self.fs = pathlib.Path(tempfile.mkdtemp(dir=self.home))
        for sub in ['Applications', 'Library/PrivilegedHelperTools', 'Library/LaunchDaemons',
                    'private/var/db', 'private/var/log', 'private/var/backups', SESSION]:
            (self.fs / sub).mkdir(parents=True, exist_ok=True)
        self.base = self.fs / HELPER
        self.pl = self.fs / PLIST
        self.db = self.fs / DB

    def sandbox(self, mode, stage, volume='/', *, ok=True):
        # Refuse any fixture that might use host tools by path. Replace all absolute
        # data paths with a test root and all privileged operations with shell stubs.
        script_root = self.archives[mode] / 'Payload.pkg' / 'Scripts'
        src = (script_root / stage).read_text()
        run('/bin/sh','-n',script_root / stage)
        self.assertIsNone(re.search(r'\b(sudo|installer|tailscale|networksetup|scutil|ssh|curl)\s',src))
        self.assertNotIn('/bin/launchctl',src)
        for base in ['/Applications','/Library','/Users','/private']:
            src = re.sub(r'(?<=[=\s])'+base+r'(?=[/\s;])',str(self.fs)+base,src)
        self.assertNotRegex(src,r'(?<=[=\s])/(Library|Applications|Users|private)(?=[/\s;])')
        src = src.replace('source_dir=$(cd -P "$(dirname "$0")" && pwd -P)',f'source_dir="{script_root}"')
        src = src.replace('[ "$(stat -f \'%u\' "$login")" = 60501 ]','[ -d "$login" ]')
        prelude = r"""
id() { if [ "$#" = 1 ]; then echo 0; else echo 60501; fi; }
stat() { if [ "$2" = "%u" ]; then echo 0; else /usr/bin/stat "$@"; fi; }
install() { shift 4; /usr/bin/install "$@"; }
sleep() { :; }
launchctl() {
  printf '%s\n' "$*" >> "$testdir/jobs"
  case "$1" in
   print)
    if [ "$2" = "gui/60501/io.github.tiezbro.roamfin.agent" ]; then [ -f "$testdir/agent" ];return; fi
    [ -f "$testdir/worker" ] || return 1
    echo 'state = running';echo 'pid = 123';;
   bootout) unlink "$testdir/worker";;
   bootstrap) [ ! -f "$testdir/deny" ] || return 1; touch "$testdir/worker";;
   *) exit 77;;
  esac
}
"""
        f = self.fs / ('fixture-'+stage)
        if mode == 'pkg':
            prelude=prelude.replace('else echo 60501; fi;', 'else return 1; fi;')
        f.write_text("testdir="+str(self.fs)+"\n"+prelude+src)
        res=sp.run(['/bin/sh',f,'test.pkg','/Applications',volume],cwd=self.fs,
                   capture_output=True,text=True,timeout=10,env={'PATH':'/usr/bin:/bin:/usr/sbin:/sbin'})
        self.assertEqual(res.returncode==0,ok,res.stdout+res.stderr)
        return res

    def install_fresh(self):
        self.sandbox('site-pkg','preinstall')
        self.sandbox('site-pkg','postinstall')
        self.assertEqual(digest(self.pl),digest(ROOT / 'mac/worker.plist'))
        self.assertEqual(digest(self.base/'msroute'),digest(ROOT / 'route/msroute'))
        self.assertTrue((self.fs/'worker').exists())
        (self.fs/'jobs').unlink()

    def test_artifacts(self):
        for mode, archive in self.archives.items():
            doc=ET.parse(archive/'Distribution')
            self.assertEqual(doc.find('domains').get('enable_anywhere'),'false')
            self.assertEqual(doc.find('options').get('hostArchitectures'),'arm64')
            component=archive/'Payload.pkg'
            metadata=ET.parse(component/'PackageInfo')
            self.assertEqual(metadata.getroot().get('auth'),'root')
            self.assertEqual(metadata.getroot().get('relocatable'),'false')
            self.assertEqual(metadata.getroot().get('version'),self.version)
            if mode in ('pkg','site-pkg'):
                self.assertEqual(metadata.getroot().get('install-location'),'/Applications')
                self.assertEqual(doc.findtext('title'),'Roamfin')
                self.assertEqual(metadata.getroot().get('identifier'),'io.github.tiezbro.roamfin.package.app')
                self.assertEqual([p.name for p in (component/'Payload').glob('*.app')],['Roamfin.app'])
                contents = component/'Payload/Roamfin.app/Contents'
                info = plistlib.loads((contents/'Info.plist').read_bytes())
                self.assertEqual(info['CFBundleIdentifier'],'io.github.tiezbro.roamfin')
                self.assertEqual(info['CFBundleExecutable'],'Roamfin')
                self.assertTrue(os.access(contents/'MacOS/Roamfin',os.X_OK))
            else:
                self.assertFalse((component/'Payload').exists())
            if mode in ('site-pkg','helper'):
                self.assertEqual(digest(component/'Scripts/worker'),digest(ROOT/'roamfin'))
            if mode == 'pkg':
                scripts=component/'Scripts'
                self.assertEqual({p.name for p in scripts.iterdir()}, {'preinstall'})
                pre=(scripts/'preinstall').read_text()
                for forbidden in ('roamfin-example', '60501', 'PrivilegedHelperTools', 'launchctl', 'prepare_install'):
                    self.assertNotIn(forbidden,pre)

    def test_public_app_clean_and_legacy_host_no_side_effects(self):
        # No fixed account present, no existing worker, app-only preflight must succeed.
        shutil.rmtree(self.fs/'Users')
        self.sandbox('pkg','preinstall')
        for path in (self.base,self.pl,self.db,self.fs/'jobs'):
            self.assertFalse(path.exists())
        # Existing partial or foreign route installation is not the app package's business.
        self.base.mkdir()
        (self.base/'roamfin').write_text('different worker')
        self.pl.write_text('different service')
        self.sandbox('pkg','preinstall')
        self.assertEqual((self.base/'roamfin').read_text(),'different worker')
        self.assertEqual(self.pl.read_text(),'different service')
        self.assertFalse((self.fs/'jobs').exists())

    def test_compatible_no_service_touch(self):
        self.install_fresh()
        (self.fs/'agent').touch()
        (self.fs/SESSION/'active').touch()
        (self.db/'msroute.ledger').touch()
        hashes=[(file,file.stat().st_ino,digest(file)) for file in [self.base/'msroute',self.base/'roamfin',self.pl]]
        self.sandbox('pkg','preinstall')
        for mode in ('site-pkg','helper'):
            self.sandbox(mode,'preinstall')
            self.sandbox(mode,'postinstall')
        self.assertFalse((self.fs/'jobs').exists())
        for file,inode,h in hashes:
            self.assertEqual((file.stat().st_ino,digest(file)),(inode,h))

    def test_rename_preserves_legacy_and_checks_new_destination(self):
        self.install_fresh()
        apps = self.fs / 'Applications'
        legacy = apps / 'LegacyClient.app'
        shutil.copytree(self.app,legacy)
        old = legacy/'Contents/MacOS/Roamfin'
        old.rename(old.with_name('LegacyClient'))
        plist = legacy / 'Contents/Info.plist'
        config = plistlib.loads(plist.read_bytes())
        config.update(CFBundleExecutable='LegacyClient',CFBundleShortVersionString='0.0.1',CFBundleVersion='1')
        plist.write_bytes(plistlib.dumps(config))
        original = digest(plist)
        self.sandbox('pkg','preinstall')
        self.sandbox('site-pkg','preinstall')
        self.sandbox('site-pkg','postinstall')
        self.assertEqual(digest(plist),original)
        dest = apps / 'Roamfin.app'
        shutil.copytree(self.app,dest)
        self.sandbox('pkg','preinstall')
        (dest/'Contents/Info.plist').write_bytes(plistlib.dumps(dict(CFBundleIdentifier='other.Roamfin')))
        self.sandbox('pkg','preinstall',ok=False)
        self.assertFalse((self.fs/'jobs').exists())

    def test_partial_or_changed_state(self):
        self.install_fresh()
        self.pl.write_text('modified')
        self.sandbox('pkg','preinstall')
        self.sandbox('site-pkg','preinstall',ok=False)
        self.sandbox('helper','postinstall',ok=False)
        self.sandbox('uninstall','postinstall',ok=False)
        self.assertFalse((self.fs/'jobs').exists())
        self.assertEqual(self.pl.read_text(),'modified')
        self.pl.unlink()
        self.sandbox('site-pkg','postinstall',ok=False)

    def test_offline_and_symlinks(self):
        self.sandbox('pkg','preinstall',volume='/Volumes/Other',ok=False)
        app=self.fs/'Applications/Roamfin.app'
        app.symlink_to(self.app,target_is_directory=True)
        self.sandbox('pkg','preinstall',ok=False)
        self.db.symlink_to(self.fs/'Applications',target_is_directory=True)
        self.sandbox('helper','preinstall',ok=False)
        self.assertFalse((self.fs/'jobs').exists())

    def test_bootstrap_failure_preserves_host(self):
        (self.fs/'deny').touch()
        self.sandbox('helper','postinstall',ok=False)
        for path in (self.base,self.pl,self.db):
            self.assertFalse(path.exists())

    def test_uninstall_respects_active_state(self):
        self.install_fresh()
        for item in (self.fs/'agent',self.fs/SESSION/'active',self.fs/SESSION/'testing',
                     self.fs/SESSION/'managed',self.db/'msroute.ledger'):
            item.touch()
            self.sandbox('uninstall','preinstall',ok=False)
            self.sandbox('uninstall','postinstall',ok=False)
            self.assertTrue((self.fs/'worker').exists())
            item.unlink()
        self.sandbox('uninstall','preinstall')
        self.sandbox('uninstall','postinstall')
        self.assertFalse((self.fs/'worker').exists())
        self.assertFalse(self.base.exists())
        backup=next((self.fs/'private/var/backups').iterdir())
        self.assertEqual(digest(backup/'tools/msroute'),digest(ROOT/'route/msroute'))
        self.assertTrue((backup/'state/attested').exists())
        self.sandbox('uninstall','postinstall')
        self.install_fresh()


if __name__=='__main__':
    unittest.main()
