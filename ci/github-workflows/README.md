# Activate the workflows

These belong in `.github/workflows/`, which the delivery tool could not write. From the
project root in PowerShell, before the first push:

    New-Item -ItemType Directory -Force .github\workflows
    Move-Item ci\github-workflows\*.yml .github\workflows\
