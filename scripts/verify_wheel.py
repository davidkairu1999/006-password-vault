"""Install the wheel cleanly and execute outside the source checkout."""

import os
import subprocess
import tempfile
import venv
from pathlib import Path

root = Path(__file__).resolve().parents[1]
qa = root / ".qa"
qa.mkdir(exist_ok=True)
environment = qa / "wheel-env"
venv.EnvBuilder(with_pip=True, clear=True).create(environment)
python = environment / "bin/python"
wheels = list((root / "dist").glob("*.whl"))
assert len(wheels) == 1
subprocess.run([str(python), "-m", "pip", "install", str(wheels[0])], check=True)
subprocess.run([str(python), "-m", "pip", "check"], check=True)
cwd = Path(os.environ.get("RUNNER_TEMP", str(root.parent))).resolve()
assert not cwd.is_relative_to(root)
subprocess.run(
    [
        str(python),
        "-I",
        "-c",
        'import password_vault,sys; assert "site-packages" in password_vault.__file__; '
        'print("Verified wheel import outside source checkout")',
    ],
    cwd=cwd,
    check=True,
)
directory = Path(tempfile.mkdtemp(prefix="wheel-demo-", dir=qa))
subprocess.run(
    [
        str(python),
        "-I",
        str(root / "scripts/demo.py"),
        "--directory",
        str(directory),
        "--output",
        str(qa / "wheel-demo.txt"),
    ],
    cwd=cwd,
    check=True,
)
print(
    "PASS: clean installed wheel, external cwd, real TTY synthetic CRUD, "
    "both entry points"
)
