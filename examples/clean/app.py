import os

# Clean: secrets come from the environment, never from the code.
api_key = os.environ["API_KEY"]
database_url = os.environ["DATABASE_URL"]
