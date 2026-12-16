"""Windows DPAPI, through cred-helper.exe when it is installed (helper/install.sh), else through powershell.exe.

Without entropy (open tier): the ConvertFrom-SecureString hex format, so existing .dpapi files import as they are.
With entropy (locked and confirm tiers, key slots): ProtectedData base64, which DPAPI only opens when given the same entropy back.
Values travel as base64 on stdin/stdout: never in argv (ps), and no codepage trouble.
"""

import base64
import binascii
import glob
import html
import os
import re
import select
import subprocess
import time
from pathlib import Path

from .core import CredError

TIMEOUT = 30                # seconds for one DPAPI call
HEX_BLOB_RE = re.compile(r"^(?:[0-9a-fA-F]{2})+\Z")         # \Z, not $: a trailing newline would split a helper request in two
B64_BLOB_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}\Z")
HELPER_PATHS = "/mnt/c/Users/*/AppData/Local/Programs/cred/cred-helper.exe"
HELPER_PROTOCOL = "1"

_PRELUDE = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\n"
PS_SCRIPTS = {
    "protect-text": _PRELUDE + r"""
$text = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim()))
ConvertFrom-SecureString (ConvertTo-SecureString $text -AsPlainText -Force)
""",
    "unprotect-text": _PRELUDE + r"""
$secure = ConvertTo-SecureString ([Console]::In.ReadToEnd().Trim())
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
try { $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($plain))
""",
    "protect": _PRELUDE + r"""
Add-Type -AssemblyName System.Security
$entropy, $data = [Console]::In.ReadToEnd().Trim() -split '\s+'
$out = [Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String($data), [Convert]::FromBase64String($entropy), 'CurrentUser')
[Convert]::ToBase64String($out)
""",
    "unprotect": _PRELUDE + r"""
Add-Type -AssemblyName System.Security
$entropy, $blob = [Console]::In.ReadToEnd().Trim() -split '\s+'
$out = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($blob), [Convert]::FromBase64String($entropy), 'CurrentUser')
[Convert]::ToBase64String($out)
""",
}


def find_helper():
    """cred-helper.exe from CREDSTORE_HELPER, else where helper/install.sh puts it; None means powershell.exe."""
    if exe := os.environ.get("CREDSTORE_HELPER"):
        return None if exe == "off" else exe
    found = glob.glob(HELPER_PATHS)
    return found[0] if len(found) == 1 else None


def default_backend():
    exe = find_helper()
    return Helper(exe) if exe else PowerShell()


def windows_cwd(exe):
    """A Windows-side working directory, so Windows is not handed a \\\\wsl.localhost path to start from."""
    return str(Path(exe).parent) if exe.startswith("/mnt/") else None


class Backend:
    """The four DPAPI calls; subclasses only say how a request reaches Windows. Tests use a fake with the same four methods."""

    exe = ""

    def protect(self, secret):
        blob = self._run("protect-text", base64.b64encode(secret.encode()).decode())
        if not HEX_BLOB_RE.match(blob):
            raise CredError(f"{self.exe} returned something that is not a DPAPI blob")
        return blob

    def unprotect(self, blob):
        if not HEX_BLOB_RE.match(blob):
            raise CredError("stored blob is not hex: the database is damaged")
        return self._decode(self._run("unprotect-text", blob)).decode()

    def protect_bytes(self, data, entropy):
        blob = self._run("protect", base64.b64encode(entropy).decode(), base64.b64encode(data).decode())
        if not B64_BLOB_RE.match(blob):
            raise CredError(f"{self.exe} returned something that is not a DPAPI blob")
        return blob

    def unprotect_bytes(self, blob, entropy):
        if not B64_BLOB_RE.match(blob):
            raise CredError("stored blob is not base64: the database is damaged")
        return self._decode(self._run("unprotect", base64.b64encode(entropy).decode(), blob))

    def _decode(self, answer):
        try:
            return base64.b64decode(answer, validate=True)
        except binascii.Error:
            raise CredError(f"{self.exe} returned an unreadable answer") from None

    def _run(self, op, *args):
        raise NotImplementedError


class PowerShell(Backend):
    """One powershell.exe per call."""

    def __init__(self, exe=None):
        self.exe = exe or os.environ.get("CREDSTORE_POWERSHELL", "powershell.exe")

    def _run(self, op, *args):
        cmd = [self.exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.b64encode(PS_SCRIPTS[op].encode("utf-16-le")).decode()]
        try:
            r = subprocess.run(cmd, input=" ".join(args).encode(), capture_output=True, timeout=TIMEOUT)
        except FileNotFoundError:
            raise CredError(f"{self.exe} not found: cred needs WSL2 with Windows interop (or set CREDSTORE_POWERSHELL)") from None
        except subprocess.TimeoutExpired:
            raise CredError(f"{self.exe} did not answer within {TIMEOUT}s") from None
        if r.returncode:
            raise CredError(f"DPAPI call failed: {ps_error(r.stderr)}")
        return r.stdout.decode("ascii", "replace").strip()


class Helper(Backend):
    """cred-helper.exe: a native program, so no PowerShell start-up and no script scan on each call. It answers one line
    per request line until its stdin closes; with keep_alive one process serves every call instead of one per call."""

    def __init__(self, exe, keep_alive=False):
        self.exe, self.keep_alive = exe, keep_alive
        self._proc = None

    def protocol(self):
        return self._run("ping")

    def close(self, kill=False):
        """End the kept-alive process: it exits when its stdin closes."""
        proc, self._proc = self._proc, None
        if proc is None:
            return
        if kill:
            proc.kill()
        for pipe in (proc.stdin, proc.stdout):
            try:
                pipe.close()
            except OSError:
                pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    def call(self, op, *args, timeout=None):
        """One request -> (True, its answer) or (False, the helper's error message)."""
        timeout = timeout or TIMEOUT
        line = " ".join((op, *args)).encode() + b"\n"
        answer = self._ask(line, timeout) if self.keep_alive else self._once(line, timeout)
        status, _, payload = answer.partition(" ")
        if status not in ("ok", "err"):
            raise CredError(f"{self.exe} sent an unreadable answer")
        return status == "ok", payload

    def _run(self, op, *args):
        ok, payload = self.call(op, *args)
        if not ok:
            raise CredError(f"DPAPI call failed: {explain(payload)}")
        return payload

    def _once(self, line, timeout):
        try:
            r = subprocess.run([self.exe], input=line, capture_output=True, timeout=timeout, cwd=windows_cwd(self.exe))
        except OSError as e:
            raise self._cannot_start(e) from None
        except subprocess.TimeoutExpired:
            raise CredError(f"{self.exe} did not answer within {timeout}s") from None
        if r.returncode:
            raise CredError(f"{self.exe} failed: {r.stderr.decode('utf-8', 'replace').strip()[-300:] or f'exit code {r.returncode}'}")
        return r.stdout.decode("utf-8", "replace").strip()

    def _ask(self, line, timeout):
        if self._proc is None or self._proc.poll() is not None:
            self.close()
            try:
                self._proc = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                              cwd=windows_cwd(self.exe))
            except OSError as e:
                raise self._cannot_start(e) from None
        try:
            self._proc.stdin.write(line)
            self._proc.stdin.flush()
            return self._read_line(self._proc.stdout.fileno(), timeout)
        except OSError:
            self.close(kill=True)
            raise CredError(f"{self.exe} stopped answering") from None
        except CredError:
            self.close(kill=True)
            raise

    def _read_line(self, fd, timeout):
        data, deadline = b"", time.monotonic() + timeout
        while not data.endswith(b"\n"):
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([fd], [], [], left)[0]:
                raise CredError(f"{self.exe} did not answer within {timeout}s")
            chunk = os.read(fd, 65536)
            if not chunk:
                raise CredError(f"{self.exe} stopped answering")
            data += chunk
        return data.decode("utf-8", "replace").strip()

    def _cannot_start(self, e):
        return CredError(f"cannot start {self.exe}: {e.strerror} (set CREDSTORE_HELPER, or CREDSTORE_HELPER=off for powershell.exe)")


def explain(msg):
    if "Key not valid" in msg:
        return msg + " (the blob was protected by another Windows user or machine)"
    if "data is invalid" in msg:
        return msg + " (wrong key for this blob)"
    return msg


def ps_error(raw):
    """powershell.exe -EncodedCommand reports errors as CLIXML on stderr: keep the first message line."""
    text = raw.decode("utf-8", "replace")
    m = re.search(r'<S S="Error">(.*?)</S>', text, re.S)
    return explain(" ".join(html.unescape((m.group(1) if m else text).replace("_x000D__x000A_", " ")).split())[:300] or "no error text")
