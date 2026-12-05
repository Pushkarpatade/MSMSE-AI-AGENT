FROM python:3.11-slim

WORKDIR /app

# Install dependencies first for better caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy all source files
COPY . .

# Render dynamically assigns $PORT
EXPOSE 8000

CMD sh -c "uvicorn web_app:app --host 0.0.0.0 --port ${PORT:-8000}"
