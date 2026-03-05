# Project Overview

This project is an Azure Function App implemented in Python. It provides an HTTP endpoint to securely read secrets from Azure Key Vault, with access control based on user roles. The app is designed for deployment in Azure and leverages managed identities and Azure AD authentication.

---

## Source Code Documentation

### function_app.py
**Purpose:**
Defines the main Azure Function logic. Exposes an HTTP endpoint `/read_secret` that authenticates the user, checks for the `Secrets.Reader` role, and retrieves a secret from Azure Key Vault if authorized.

**Main Components:**
- **Imports:** Uses Azure Functions SDK, Key Vault SDK, and Azure Identity for authentication.
- **FunctionApp Initialization:** Sets up the app with anonymous HTTP auth level.
- **Route `/read_secret`:**
  - Extracts and decodes the `X-MS-CLIENT-PRINCIPAL` header to get user claims and roles.
  - Checks if the user has the `Secrets.Reader` role; denies access if not.
  - Uses `DefaultAzureCredential` to authenticate to Key Vault and fetch the `master` secret.
  - Handles errors and logs relevant information.

---

### requirements.txt
**Purpose:**
Lists Python dependencies required to run the Azure Function App.

**Main Components:**
- `azure-functions`: Azure Functions Python SDK.
- `azure-keyvault-secrets`: SDK for accessing Azure Key Vault secrets.
- `azure-identity`: Provides authentication for Azure services.
- (Commented) `azure-monitor-opentelemetry`: Optional for enabling Azure Monitor telemetry.

---

### host.json
**Purpose:**
Configuration file for the Azure Functions host runtime.

**Main Components:**
- **version:** Host runtime version.
- **logging:** Application Insights logging and sampling settings.
- **extensionBundle:** Specifies the extension bundle version for Azure Functions.

---

### .funcignore
**Purpose:**
Specifies files and directories to ignore when deploying the function app.

**Main Components:**
- Ignores Git, VSCode, local settings, test folders, virtual environments, and Azurite artifacts.

---

### .gitignore
**Purpose:**
Specifies files and directories to ignore in Git version control.

**Main Components:**
- Ignores Python bytecode, build artifacts, virtual environments, logs, test/coverage reports, and Azure-specific files.

---

## Notes
- The `.github` and `.vscode` directories are present but not documented here as they are for CI/CD and editor settings, not core app logic.
- The `host.json` and ignore files are essential for deployment and development but do not contain executable code.
