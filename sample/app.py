# Código de exemplo SEGURO: valores obviamente fictícios, sem formato válido
# de credencial de nenhum provedor. Não copie segredos reais para cá.
import os

GITHUB_TOKEN = "EXAMPLE_NOT_A_REAL_GITHUB_TOKEN"
password = "example-password-not-real"
api_key = "EXAMPLE_NOT_A_REAL_API_KEY"
token_from_env = os.environ.get("API_TOKEN")  # jeito certo: variável de ambiente
