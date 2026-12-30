from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
# same regex as the Django one, but Starlette uses fullmatch, so it is safe here
app.add_middleware(CORSMiddleware, allow_origin_regex=r"https://(.*\.)?example\.org", allow_credentials=True)
