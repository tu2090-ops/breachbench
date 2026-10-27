from setuptools import find_packages, setup

setup(
    name="breachbench",
    version="1.2.0",
    description="Open-source security benchmark and scanner for AI agents, code vulnerabilities, malware, phishing, and OWASP API Top 10.",
    author="Tanushree Umathe",
    license="MIT",
    packages=find_packages(include=["breachbench*", "app*", "labs*"]),
    include_package_data=True,
    python_requires=">=3.9",
    install_requires=[
        "fastapi>=0.110.0",
        "pydantic>=2.6.0",
        "uvicorn>=0.27.0",
        "httpx>=0.27.0",
    ],
    entry_points={
        "console_scripts": [
            "breachbench=breachbench.cli:main",
        ],
    },
)
