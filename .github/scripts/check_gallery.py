"""Checks the files a pull request adds to the gallery. Pull request files are only ever read, never run."""
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

FORMATS = {
    ".mp4": "mov", ".mov": "mov", ".m4v": "mov",
    ".mkv": "matroska", ".webm": "matroska",
    ".avi": "avi", ".wmv": "asf", ".gif": "gif",
}
YOUTUBE_SUFFIX = ".youtube.json"
MAX_BYTES = 100_000_000


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def changed_files(base, head):
    fields = git("diff", "--raw", "-z", "--no-renames", "--no-abbrev", f"{base}...{head}").decode("utf-8", "replace").split("\0")
    for info, path in zip(fields[::2], fields[1::2]):
        _, mode, _, sha, status = info.lstrip(":").split(" ")
        yield path, mode, sha, status


def run_media_tool(args):
    try:
        done = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=900)
    except subprocess.TimeoutExpired:
        return None, "it took too long to check"
    return done, done.stderr


def check_video(path, extension):
    safe_input = ["-protocol_whitelist", "file", "-f", FORMATS[extension], "-i", path]
    probe, _ = run_media_tool(["ffprobe", "-v", "error", "-select_streams", "v:0", "-show_entries",
                               "stream=codec_name,width,height", "-of", "json", *safe_input])
    streams = json.loads(probe.stdout or "{}").get("streams") if probe and probe.returncode == 0 else None
    if not streams:
        return f"is not a real {extension} video, or it is corrupted"
    decode, errors = run_media_tool(["ffmpeg", "-v", "error", "-nostdin", "-xerror", *safe_input,
                                     "-map", "0:v:0", "-map", "0:a?", "-f", "null", "-"])
    if decode is None or decode.returncode != 0 or errors.strip():
        return "does not play from start to finish, so it is probably corrupted"
    return None


def youtube_exists(video_id):
    url = "https://www.youtube.com/oembed?format=json&url=" + urllib.parse.quote(f"https://www.youtube.com/watch?v={video_id}", safe="")
    try:
        with urllib.request.urlopen(url, timeout=20):
            return True
    except urllib.error.HTTPError as error:
        if error.code in (400, 401, 403, 404):
            return False
        raise


def check_youtube(path, exists=youtube_exists):
    if os.path.getsize(path) > 4096:
        return "is too large for a YouTube link file"
    try:
        with open(path, encoding="utf-8") as file:
            data = json.load(file)
    except (ValueError, RecursionError):
        return "is not valid JSON"
    if not isinstance(data, dict) or not set(data) <= {"youtubeId", "title"} or not isinstance(data.get("title", ""), str):
        return "may only contain `youtubeId` and `title`"
    video_id = data.get("youtubeId")
    if not isinstance(video_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{11}", video_id):
        return "does not contain a valid YouTube video ID"
    return None if exists(video_id) else "links to a YouTube video that is missing, private or can't be embedded"


def check_malware(path):
    done = subprocess.run(["clamscan", "--no-summary", "--alert-exceeds-max=yes", "--max-filesize=200M",
                           "--max-scansize=400M", "--max-scantime=600000", path], capture_output=True, text=True, errors="replace")
    if done.returncode == 0:
        return None
    if done.returncode == 1:
        return "was flagged by the malware scan"
    raise RuntimeError("clamscan could not run: " + done.stderr)


def check_name(path):
    folder, _, name = path.rpartition("/")
    if folder != "gallery":
        return "is not directly inside the `gallery` folder"
    if re.search(r'[\x00-\x1f\x7f<>:"|?*\x5c]', name) or len(name) > 120:
        return "has a name Windows can't use"
    if not name.lower().endswith((YOUTUBE_SUFFIX, *FORMATS)):
        return "is not a supported media file"
    return None


def check_file(path, mode, sha, status):
    if status != "A":
        return "changes or removes a file that is already in the repository"
    if mode != "100644":
        return "is not a regular file"
    if problem := check_name(path):
        return problem
    if int(git("cat-file", "-s", sha)) > MAX_BYTES:
        return "is larger than 100 MB"
    extension = os.path.splitext(path)[1].lower()
    with tempfile.TemporaryDirectory() as folder:
        copy = os.path.join(folder, "file" + extension)
        with open(copy, "wb") as file:
            subprocess.run(["git", "cat-file", "blob", sha], check=True, stdout=file)
        if problem := check_malware(copy):
            return problem
        return check_youtube(copy) if path.lower().endswith(YOUTUBE_SUFFIX) else check_video(copy, extension)


def label(path):
    return "`" + re.sub(r"[`\x00-\x1f\x7f]", "?", path)[:200] + "`"


def main(base, head, report_path, by_owner):
    lines, failed, checked = [], False, 0
    for path, mode, sha, status in changed_files(base, head):
        if by_owner and (not path.startswith("gallery/") or status != "A"):
            lines.append(f"- ➖ {label(path)}: owner change, not checked")
            continue
        checked += 1
        problem = check_file(path, mode, sha, status)
        failed |= problem is not None
        lines.append(f"- ❌ {label(path)} {problem}" if problem else f"- ✅ {label(path)}")
    if not lines:
        failed, lines = True, ["- ❌ This pull request doesn't change any files"]
    title = "Some files can't be added" if failed else "All files passed" if checked else "No gallery files to check"
    report = f"### {title}\n\nChecked for supported type, corruption and malware.\n\n" + "\n".join(lines[:200]) + "\n"
    with open(report_path, "w", encoding="utf-8") as file:
        file.write(report)
    print(report)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3], os.environ.get("AUTHOR_ASSOCIATION") == "OWNER"))
