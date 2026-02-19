# Import Azure Functions Python library
import azure.functions as func
# Import logging for logging information
import logging
# Import base64 for decoding base64 encoded data
import base64
# Import json for parsing JSON data
import json
# Import os for environment variable access
import os
# Import SecretClient to access Azure Key Vault secrets
from azure.keyvault.secrets import SecretClient
# Import DefaultAzureCredential for authentication with Azure services
from azure.identity import DefaultAzureCredential

# Create a FunctionApp instance with anonymous HTTP authentication
app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)

# Define an HTTP-triggered route 'read_secret'
@app.route(route="read_secret")
def read_secret(req: func.HttpRequest) -> func.HttpResponse:
    # Get the client principal header for authentication
    principal_header = req.headers.get('X-MS-CLIENT-PRINCIPAL', '')
    if not principal_header:
        # If header is missing, return 401 Unauthorized
        return func.HttpResponse("Unauthorized", status_code=401)
    
    try:
        # Decode and parse the principal header
        principal = json.loads(base64.b64decode(principal_header))
    except:
        # If decoding/parsing fails, return 401 Unauthorized
        return func.HttpResponse("Unauthorized", status_code=401)
    
    # Extract user roles from claims
    roles = [c['val'] for c in principal.get('claims', []) if c.get('typ') == 'roles']
    # Extract username from claims or fallback to header
    username = next((c['val'] for c in principal.get('claims', []) 
                     if c.get('typ') in ['preferred_username', 'name', 'email']), 
                    req.headers.get('X-MS-CLIENT-PRINCIPAL-NAME', 'Unknown'))
    
    # Log the user and their roles
    logging.info(f'User: {username}, Roles: {roles}')
    
    # Check if user has the required role
    if 'Secrets.Reader' not in roles:
        # If not, return 403 Access Denied
        return func.HttpResponse("Access Denied", status_code=403)
    
    try:
        # Get Key Vault URL from environment or use default
        vault_url = os.getenv('KEY_VAULT_URL', 'https://kvault12345.vault.azure.net/')
        # Retrieve the 'master' secret from Key Vault
        secret = SecretClient(vault_url=vault_url, credential=DefaultAzureCredential()).get_secret("master")
        # Return the secret value in the response
        return func.HttpResponse(f"Secret: {secret.value}", status_code=200)
    except Exception as e:
        # Log and return error if Key Vault access fails
        logging.error(f'Key Vault error: {e}')
        return func.HttpResponse(f"Error: {str(e)}", status_code=500)