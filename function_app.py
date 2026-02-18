import azure.functions as func
import logging
import base64
import json
import os
from azure.keyvault.secrets import SecretClient
from azure.identity import DefaultAzureCredential

# Create a FunctionApp instance with anonymous HTTP authentication
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

@app.route(route="read_secret")
def read_secret(req: func.HttpRequest) -> func.HttpResponse:
    """
    HTTP-triggered Azure Function to read a secret from Azure Key Vault.
    - Authenticates the user via the X-MS-CLIENT-PRINCIPAL header.
    - Checks for the 'Secrets.Reader' role in the user's claims.
    - Returns the value of the 'master' secret if authorized.
    """
    # Extract the client principal header for authentication
    principal_header = req.headers.get('X-MS-CLIENT-PRINCIPAL', '')
    if not principal_header:
        return func.HttpResponse("Unauthorized", status_code=401)
    
    try:
        # Decode and parse the principal header
        principal = json.loads(base64.b64decode(principal_header))
    except:
        return func.HttpResponse("Unauthorized", status_code=401)
    
    # Extract roles and username from claims
    roles = [c['val'] for c in principal.get('claims', []) if c.get('typ') == 'roles']
    username = next((c['val'] for c in principal.get('claims', []) 
                     if c.get('typ') in ['preferred_username', 'name', 'email']), 
                    req.headers.get('X-MS-CLIENT-PRINCIPAL-NAME', 'Unknown'))
    
    logging.info(f'User: {username}, Roles: {roles}')
    
    # Check if user has the required role
    if 'Secrets.Reader' not in roles:
        return func.HttpResponse("Access Denied", status_code=403)
    
    try:
        # Retrieve the Key Vault URL from environment and get the secret
        vault_url = os.getenv('KEY_VAULT_URL', 'https://kvault12345.vault.azure.net/')
        secret = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential()).get_secret("master")
        return func.HttpResponse(f"Secret: {secret.value}", status_code=200)
    except Exception as e:
        logging.error(f'Key Vault error: {e}')
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)
