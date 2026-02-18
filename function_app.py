import azure.functions as func
import logging
import base64
import json
import os
from azure.keyvault.secrets import SecretClient
from azure.identity import DefaultAzureCredential

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

@app.route(route="read_secret")
def read_secret(req: func.HttpRequest) -> func.HttpResponse:
    """
    Azure Function endpoint to read a secret from Azure Key Vault.
    - Authenticates the user using the 'X-MS-CLIENT-PRINCIPAL' header.
    - Checks if the user has the 'Secrets.Reader' role.
    - Retrieves the 'master' secret from the configured Key Vault if authorized.
    Returns:
        func.HttpResponse: The secret value if authorized, or an error/denied message.
    """
    principal_header = req.headers.get('X-MS-CLIENT-PRINCIPAL', '')
    if not principal_header:
        return func.HttpResponse("Unauthorized", status_code=401)
    
    try:
        principal = json.loads(base64.b64decode(principal_header))
    except:
        return func.HttpResponse("Unauthorized", status_code=401)
    
    roles = [c['val'] for c in principal.get('claims', []) if c.get('typ') == 'roles']
    username = next((c['val'] for c in principal.get('claims', []) 
                     if c.get('typ') in ['preferred_username', 'name', 'email']), 
                    req.headers.get('X-MS-CLIENT-PRINCIPAL-NAME', 'Unknown'))
    
    logging.info(f'User: {username}, Roles: {roles}')
    
    if 'Secrets.Reader' not in roles:
        return func.HttpResponse("Access Denied", status_code=403)
    
    try:
        vault_url = os.getenv('KEY_VAULT_URL', 'https://kvault12345.vault.azure.net/')
        secret = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential()).get_secret("master")
        return func.HttpResponse(f"Secret: {secret.value}", status_code=200)
    except Exception as e:
        logging.error(f'Key Vault error: {e}')
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)