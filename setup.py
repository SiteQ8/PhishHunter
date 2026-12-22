#!/usr/bin/env python3
"""
Setup script for PhishHunter
"""
from setuptools import setup

with open("README.md", "r", encoding="utf-8") as fh:
    long_description = fh.read()

with open("requirements.txt", "r", encoding="utf-8") as fh:
    requirements = [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="phishhunter",
    version="1.1.0",
    author="Ali AlEnezi",
    author_email="site@hotmail.com",
    description="Looks at a link from six sides and says how likely it is to be phishing",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/SiteQ8/PhishHunter",
    py_modules=["phishhunter"],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "License :: OSI Approved :: MIT License",
        "Operating System :: OS Independent",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.7",
        "Programming Language :: Python :: 3.8",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Topic :: Security",
        "Topic :: Internet :: WWW/HTTP",
    ],
    python_requires=">=3.7",
    install_requires=requirements,
    entry_points={
        "console_scripts": [
            "phishhunter=phishhunter:main",
        ],
    },
    keywords="phishing security cybersecurity malware detection",
)
