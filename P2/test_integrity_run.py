import os
os.environ.setdefault("SEC_ENV", "local")

import sys
sys.path.insert(0, "security")
from security.integrity_check import DirTarget, RestartLimiter, expected, check

NAME = "ingestion-pt-aveiro-dc1-r01-n02"

# pasta que simula o filesystem do contentor
fake_container = "/tmp/ssle_fake_container"
target = DirTarget(fake_container)

files = expected(NAME)
pending, limiter = set(), RestartLimiter(min_interval=0)

print("== ciclo 1: contentor vazio (tudo deve faltar e ser reposto) ==")
check(NAME, target, files, pending, limiter)

print("== ciclo 2: já reposto, deve estar tudo ok ==")
ok = check(NAME, target, files, pending, limiter)
print("limpo?" , ok)

print("== ciclo 3: adultera o ficheiro de código e confirma deteção+reposição ==")
import glob
py_files = glob.glob(f"{fake_container}/opt/ssle/*.py")
with open(py_files[0], "a") as f:
    f.write("\n# hackeado\n")
ok = check(NAME, target, files, pending, limiter)
print("limpo?", ok)  # False
ok = check(NAME, target, files, pending, limiter)
print("depois do restart pendente processado, limpo?", ok)  # True, pending vazio
