from setuptools import setup, find_packages

setup(
    name="veilux-ng",
    version="3.1.0",
    author="Lordradeez.exe",
    description="VEILUX-NG — Integrated OSINT Framework | NDPA 2023 Compliant",
    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=[
        "requests>=2.31.0",
        "phonenumbers>=8.13.30",
        "python-whois>=0.9.4",
        "python-dotenv>=1.0.0",
        "colorama>=0.4.6",
        "beautifulsoup4>=4.12.0",
    ],
    extras_require={
        "dev": [
            "pytest>=8.2.0",
            "pytest-mock>=3.14.0",
        ]
    },
)
