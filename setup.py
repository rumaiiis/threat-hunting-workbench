"""Setup configuration for threat-hunting-workbench."""

from setuptools import setup, find_packages

setup(
    name="threat-hunting-workbench",
    version="1.0.0",
    description="Structured threat hunting workbench with MITRE ATT&CK mapping",
    author="Rumais PP",
    python_requires=">=3.9",
    package_dir={"": "src"},
    packages=find_packages(where="src"),
    install_requires=[
        "pyyaml>=6.0",
    ],
    entry_points={
        "console_scripts": [
            "threat-hunt=threat_hunting.cli:main",
        ],
    },
)
