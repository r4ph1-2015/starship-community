import os
import shutil
import subprocess
import tempfile
import unittest

import check_gallery as check


class CheckGalleryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = folder.name

    def path(self, name, content=b""):
        path = os.path.join(self.folder, name)
        with open(path, "wb") as file:
            file.write(content)
        return path

    def video(self, name):
        path = os.path.join(self.folder, name)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-f", "lavfi", "-i", "testsrc=size=320x180:rate=15:duration=2", path], check=True)
        return path

    def test_every_supported_format_is_accepted(self):
        for extension in check.FORMATS:
            with self.subTest(extension):
                self.assertIsNone(check.check_video(self.video("video" + extension), extension))

    def test_corrupted_video_is_rejected(self):
        with open(self.video("good.mp4"), "rb") as file:
            data = bytearray(file.read())
        middle = data.index(b"mdat") + 200
        data[middle:middle + 3000] = b"\xff" * 3000
        self.assertIsNotNone(check.check_video(self.path("bad.mp4", bytes(data)), ".mp4"))

    def test_other_files_named_as_video_are_rejected(self):
        self.assertIsNotNone(check.check_video(self.path("a.mp4", b"MZ" + b"\0" * 500), ".mp4"))
        playlist = self.path("b.mp4", b"#EXTM3U\n#EXTINF:1,\nfile:///etc/passwd\n")
        self.assertIsNotNone(check.check_video(playlist, ".mp4"))

    def test_names(self):
        self.assertIsNone(check.check_name("gallery/Käse & friends.mp4"))
        self.assertIsNone(check.check_name("gallery/Song.youtube.json"))
        for bad in ("gallery/a.exe", "gallery/a.json", "gallery/sub/a.mp4", "a.mp4", "gallery/a:b.mp4", ".github/workflows/a.yml"):
            with self.subTest(bad):
                self.assertIsNotNone(check.check_name(bad))

    def test_youtube(self):
        good = self.path("a", b'{"youtubeId": "aqz-KE-bpKQ", "title": "Big Buck Bunny"}')
        self.assertIsNone(check.check_youtube(good, lambda _: True))
        self.assertIsNotNone(check.check_youtube(good, lambda _: False))
        for bad in (b"nope", b"[]", b'{"youtubeId": "x"}', b'{"youtubeId": "aqz-KE-bpKQ", "html": "x"}'):
            with self.subTest(bad):
                self.assertIsNotNone(check.check_youtube(self.path("b", bad), lambda _: True))

    @unittest.skipUnless(shutil.which("clamscan"), "ClamAV is not installed")
    def test_malware_scan(self):
        eicar = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        self.assertIsNotNone(check.check_malware(self.path("virus.mp4", eicar)))
        self.assertIsNone(check.check_malware(self.video("clean.mp4")))


if __name__ == "__main__":
    unittest.main()
