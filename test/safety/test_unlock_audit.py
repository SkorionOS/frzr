"""Exercise frzr-unlock against ordinary files, without mounting a disk."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from uuid import UUID

SOURCE = Path(__file__).resolve().parents[2] / 'frzr-unlock'


class UnlockAudit(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.esp = self.work / 'frzr_root' / 'boot'
        version = self.esp / 'test-deployment'
        version.mkdir(parents=True)
        (version / 'initramfs-linux.img').write_bytes(b'known initramfs')
        self.entry = self.esp / 'loader/entries/frzr.conf'
        self.entry.parent.mkdir(parents=True)
        self.entry.write_text('initrd /test-deployment/initramfs-linux.img\n')
        self.fstab = self.work / 'fstab'
        self.fstab.write_text('')
        self.log = self.work / 'audit/unlock.log'
        self.script = self.work / 'frzr-unlock'
        source = SOURCE.read_text()
        paths = {
            '/var/log/frzr': self.log.parent,
            '/frzr_root': self.esp.parent,
            '/etc/fstab': self.fstab,
            '/usr/var/lib/pacman/local': self.work / 'package-db-source',
            '/var/lib/pacman': self.work / 'package-db-target',
        }
        for original, fixture in paths.items():
            source = source.replace(original, str(fixture))
        # CI runs unprivileged. Only this fixture bypasses the root check.
        self.assertIn('if [ $EUID -ne 0 ]; then', source)
        self.script.write_text(source.replace('if [ $EUID -ne 0 ]; then', 'if false; then', 1))

        stubs = self.work / 'stubs.sh'
        stubs.write_text("""\
frzr-release() { echo test-deployment; }
mountpoint() { return 0; }
mount() { return 0; }
btrfs() { return 0; }
systemctl() { return 0; }
sync() {
    local log=${2:-}
    if [[ "${1:-}" == -- && "$log" == */unlock.log && -n "${FAIL_AUDIT_SYNC:-}" &&
          "$(tail -n 1 "$log")" == *"event=${FAIL_AUDIT_SYNC} "* ]]; then
        return 1
    fi
    command sync "$@" || return $?
    if [[ "${TRACE_ROTATION_SYNC:-0}" == 1 && $# == 2 && "$log" == */unlock.log && ! -s "$log" ]]; then
        touch "$log.rotation-synced"
    fi
}
cp() {
    if [[ "$1" = */boot/test-deployment/* ]]; then
        if [[ "${FAIL_ESP_COPY:-0}" = 1 ]]; then return 43; fi
        if [[ "${KILL_DURING_COPY:-0}" = 1 ]]; then kill -KILL "$$"; fi
        if [[ "${TERM_DURING_COPY:-0}" = 1 ]]; then kill -TERM "$$"; fi
    fi
    command cp "$@"
}
""")
        self.env = {**os.environ, 'BASH_ENV': str(stubs)}

    def run_unlock(self, **env):
        return subprocess.run(
            ['bash', str(self.script)], env={**self.env, **env}, text=True,
            capture_output=True, timeout=15,
        )

    def events(self):
        return self.log.read_text().splitlines() if self.log.is_file() else []

    def test_records_success_and_efi_operations(self):
        result = self.run_unlock()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'frzr deployment test-deployment unlocked\n')
        self.assertEqual(self.entry.read_text(), 'initrd /initramfs-linux.img\n')
        self.assertEqual((self.esp / 'initramfs-linux.img').read_bytes(), b'known initramfs')
        events = self.events()
        for phase in ('begin', 'esp_copy', 'esp_config', 'end'):
            self.assertTrue(any(f'event={phase} ' in f'{line} ' for line in events), events)
        self.assertIn('status=0', events[-1])
        self.assertTrue(all('caller=' in line and 'boot_id=' in line for line in events), events)

    def test_missing_efi_source_still_records_copy_failure(self):
        (self.esp / 'test-deployment/initramfs-linux.img').unlink()
        result = self.run_unlock()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('event=end stage=esp_copy status=1', self.events()[-1])
        self.assertEqual(self.entry.read_text(), 'initrd /test-deployment/initramfs-linux.img\n')

    def test_records_failed_copy_without_changing_exit_status(self):
        result = self.run_unlock(FAIL_ESP_COPY='1')
        self.assertEqual(result.returncode, 43, result.stderr)
        self.assertEqual(self.entry.read_text(), 'initrd /test-deployment/initramfs-linux.img\n')
        events = self.events()
        self.assertTrue(any('event=esp_copy ' in f'{line} ' for line in events), events)
        self.assertIn('event=end', events[-1])
        self.assertIn('stage=esp_copy', events[-1])
        self.assertIn('status=43', events[-1])

    def test_compresses_previous_day_and_bounds_archive_count(self):
        self.log.parent.mkdir()
        self.log.write_text('previous-day event\n')
        yesterday = time.time() - 86400
        os.utime(self.log, (yesterday, yesterday))
        for number in range(1, 15):
            archive = Path(f'{self.log}.{number}.zst')
            archive.write_bytes(subprocess.check_output(['zstd', '-qc'], input=f'archive {number}\n'.encode()))
        result = self.run_unlock()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('previous-day event', self.events())
        archive = Path(f'{self.log}.1.zst')
        self.assertEqual(subprocess.check_output(['zstd', '-qdc', str(archive)]), b'previous-day event\n')
        self.assertEqual(len(list(self.log.parent.glob('unlock.log.*.zst'))), 14)

    def test_stops_before_mutation_if_persistent_log_cannot_be_opened(self):
        self.log.parent.write_text('not a directory')
        result = self.run_unlock()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.entry.read_text(), 'initrd /test-deployment/initramfs-linux.img\n')
        self.assertFalse((self.esp / 'initramfs-linux.img').exists())

    def test_records_exit_after_begin_sync_failure(self):
        result = self.run_unlock(FAIL_AUDIT_SYNC='begin')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('event=end stage=release_check status=1', self.events()[-1])
        self.assertFalse((self.esp / 'initramfs-linux.img').exists())

    def test_stops_before_copy_if_checkpoint_sync_fails(self):
        result = self.run_unlock(FAIL_AUDIT_SYNC='esp_copy')
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn('event=end stage=esp_copy status=1', self.events()[-1])
        self.assertEqual(self.entry.read_text(), 'initrd /test-deployment/initramfs-linux.img\n')
        self.assertFalse((self.esp / 'initramfs-linux.img').exists())

    def test_keeps_checkpoint_when_killed_during_efi_write(self):
        result = self.run_unlock(KILL_DURING_COPY='1')
        self.assertEqual(result.returncode, -9, result.stderr)
        events = self.events()
        self.assertTrue(any('event=begin ' in f'{line} ' for line in events), events)
        self.assertIn('event=esp_copy', events[-1])
        self.assertFalse((self.esp / 'initramfs-linux.img').exists())

    def test_rotates_current_day_at_size_limit(self):
        self.log.parent.mkdir()
        previous = b'recorded\n' * (32 * 1024)
        self.log.write_bytes(previous)
        result = self.run_unlock(TRACE_ROTATION_SYNC='1')
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = Path(f'{self.log}.1.zst')
        self.assertTrue(archive.is_file())
        self.assertEqual(subprocess.check_output(['zstd', '-qdc', str(archive)]), previous)
        self.assertTrue(Path(f'{self.log}.rotation-synced').is_file())
        self.assertLess(self.log.stat().st_size, 256 * 1024)

    def test_records_termination_as_interrupted(self):
        result = self.run_unlock(TERM_DURING_COPY='1')
        self.assertEqual(result.returncode, -15, result.stderr)
        self.assertIn('event=end stage=esp_copy status=143', self.events()[-1])

    def test_concurrent_calls_keep_all_records_during_rotation(self):
        self.log.parent.mkdir()
        self.log.write_bytes(b'old event\n' * (32 * 1024))
        with ThreadPoolExecutor(max_workers=4) as workers:
            results = list(workers.map(lambda _: self.run_unlock(FAIL_ESP_COPY='1'), range(4)))
        self.assertEqual([r.returncode for r in results], [43] * 4)
        lines = []
        for number in range(14, 0, -1):
            archive = Path(f'{self.log}.{number}.zst')
            if archive.is_file():
                lines.extend(subprocess.check_output(['zstd', '-qdc', str(archive)], text=True).splitlines())
        lines.extend(self.events())
        events = [
            dict(field.split('=', 1) for field in line.split()[1:])
            for line in lines if ' event=' in line
        ]
        self.assertEqual(len(events), 12)
        invocations = {event['invocation'] for event in events}
        self.assertEqual(len(invocations), 4)
        for invocation in invocations:
            self.assertEqual(UUID(invocation.rsplit(':', 1)[1]).version, 4)
        for invocation in invocations:
            self.assertEqual(
                [e['event'] for e in events if e['invocation'] == invocation],
                ['begin', 'esp_copy', 'end'],
            )

    def test_identifies_shell_script_caller_without_logging_arguments(self):
        caller = self.work / 'maintenance-wrapper.sh'
        caller.write_text('bash "$1"\nexit $?\n')
        result = subprocess.run(
            ['bash', str(caller), str(self.script), 'private-argument'],
            env=self.env, text=True, capture_output=True, timeout=15,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('caller=maintenance-wrapper.sh', self.events()[0])
        self.assertTrue(all('private-argument' not in line for line in self.events()))
