# Use a slim Python image for a small footprint and reduced attack surface
FROM python:3.11-slim

# Set environment variables
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    # Disable pytest cache
    PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 \
    # Default to llama3.2 if nothing else is specified
    MODEL_NAME=llama3.2

# Set working directory
WORKDIR /app

# Install system dependencies if any are needed (none for now, but keeping for future)
# RUN apt-get update && apt-get install -y --no-install-recommends \
#     gcc \
#     && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application code
COPY . .

# Create a non-root user and switch to it for better security
RUN useradd -m agentuser && \
    chown -R agentuser:agentuser /app
USER agentuser

# The experiments directory is where the magic happens. 
# Users can mount their own experiments here.
VOLUME /app/experiments

# Set the entrypoint to the interactive runner
ENTRYPOINT ["python", "run_interactive.py"]
