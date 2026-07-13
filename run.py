import subprocess
import sys
import time

python = sys.executable

processes = [
    subprocess.Popen(
        [
            python,
            "-m",
            "uvicorn",
            "resource_server.main:app",
            "--port",
            "8000",
        ]
    ),
    subprocess.Popen(
        [
            python,
            "-m",
            "uvicorn",
            "auth_server.main:app",
            "--port",
            "8001",
        ]
    ),
    subprocess.Popen(
        [
            python,
            "-m",
            "uvicorn",
            "client.main:app",
            "--port",
            "9000",
        ]
    ),
]

print("Servers running.")
print("Client: http://localhost:9000")

try:
    while True:
        time.sleep(1)
except KeyboardInterrupt:
    for p in processes:
        p.terminate()