#!/usr/bin/env python3
"""Onde cada ficheiro da release fica dentro de cada contentor."""
import sys

COMMON = [
    "common/__init__.py",
    "common/auth.py",
    "monitoring/__init__.py",
    "monitoring/metrics.py",
    "monitoring/middleware.py",
]
SERVICE = {
    "registry": "serviceRegistry.py",
    "storage": "storageService.py",
    "ingestion": "ingestionService.py",
    "analytics": "analyticsService.py",
    "sensor": "temperature.py",
}


def layout(service_type):
    files = {src: f"/opt/ssle/{src}" for src in COMMON}
    name = SERVICE[service_type]
    files[f"services/{name}"] = f"/opt/ssle/{name}"
    return files


if __name__ == "__main__":
    for src, dst in layout(sys.argv[1]).items():
        print(src, dst)
