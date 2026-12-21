FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY patchproof ./patchproof
COPY tests ./tests
COPY pyproject.toml README.md LICENSE ./

EXPOSE 8000
CMD ["uvicorn", "patchproof.server:app", "--host", "0.0.0.0", "--port", "8000"]
