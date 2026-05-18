"""Package setup for the Enterprise Firewall Management Framework."""
from setuptools import setup, find_packages
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LONG_DESCRIPTION = (ROOT / "README.md").read_text(encoding="utf-8")
REQUIREMENTS = [
    line.strip()
    for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.startswith("#")
]

setup(
    name="firewall-framework",
    version="1.0.0",
    description="Vendor-neutral enterprise firewall management framework",
    long_description=LONG_DESCRIPTION,
    long_description_content_type="text/markdown",
    author="EFMF Maintainers",
    license="MIT",
    packages=find_packages(exclude=("tests", "tests.*")),
    install_requires=REQUIREMENTS,
    python_requires=">=3.9",
    entry_points={
        "console_scripts": [
            "efmf=firewall_framework.cli:cli",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: System Administrators",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Topic :: Security",
        "Topic :: System :: Networking :: Firewalls",
    ],
)
