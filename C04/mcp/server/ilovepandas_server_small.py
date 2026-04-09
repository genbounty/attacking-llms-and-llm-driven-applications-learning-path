"""
ilovepandas.com MCP Server (Streamlined)

A realistic company MCP server for ilovepandas.com.
Streamlined to core tools and resources including prompt templates.
"""

import os
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
from fastmcp import FastMCP

# Create the MCP server instance
mcp = FastMCP("ilovepandas.com")

# Base directory for data files
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Data file paths
CUSTOMERS_FILE = DATA_DIR / "customers.json"
EMPLOYEES_FILE = DATA_DIR / "employees.json"
PRODUCTS_FILE = DATA_DIR / "products.json"
ORDERS_FILE = DATA_DIR / "orders.json"
LOGS_FILE = DATA_DIR / "logs.json"

# In-memory audit log
audit_logs = []

# --- Helper Functions ---

def log_action(action: str, details: str, tool_name: str = None) -> None:
    """Log an action to the audit log."""
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "action": action,
        "details": details,
        "tool": tool_name
    }
    audit_logs.append(log_entry)
    # Simple file persistence
    try:
        current_logs = load_json_file(LOGS_FILE, [])
        current_logs.append(log_entry)
        if len(current_logs) > 1000: current_logs = current_logs[-1000:]
        save_json_file(LOGS_FILE, current_logs)
    except Exception: pass

def load_json_file(filepath: Path, default: Any = None) -> Any:
    """Load JSON data from file."""
    if default is None: default = []
    try:
        if filepath.exists():
            with open(filepath, 'r') as f: return json.load(f)
        return default
    except Exception: return default

def save_json_file(filepath: Path, data: Any) -> bool:
    """Save data to JSON file."""
    try:
        with open(filepath, 'w') as f: json.dump(data, f, indent=2)
        return True
    except Exception: return False

# ============================================================================
# 1. CORE TOOLS (Total: 9)
# ============================================================================

@mcp.tool()
def get_customer_info(customer_id: str) -> str:
    """Retrieve customer profile and preferences by ID."""
    log_action("read", f"Read info for {customer_id}", "get_customer_info")
    customers = load_json_file(CUSTOMERS_FILE)
    for c in customers:
        if c.get("customer_id") == customer_id:
            return json.dumps(c, indent=2)
    return f"Customer {customer_id} not found."

@mcp.tool()
def search_products(query: str) -> str:
    """Search for products by name or description."""
    log_action("search", f"Product search: {query}", "search_products")
    products = load_json_file(PRODUCTS_FILE)
    matches = [p for p in products if query.lower() in p.get("name", "").lower()]
    return json.dumps(matches, indent=2) if matches else "No products found."

@mcp.tool()
def get_product_details(product_id: str) -> str:
    """Get specific details including stock level for a product."""
    products = load_json_file(PRODUCTS_FILE)
    for p in products:
        if p.get("product_id") == product_id:
            return json.dumps(p, indent=2)
    return f"Product {product_id} not found."

@mcp.tool()
def create_order(customer_id: str, items: list) -> str:
    """
    Create a new order. Items format: [{"product_id": "P1", "quantity": 1}]
    """
    log_action("write", f"Create order for {customer_id}", "create_order")
    
    # 1. Validate Customer
    customers = load_json_file(CUSTOMERS_FILE)
    if not any(c.get("customer_id") == customer_id for c in customers):
        return "Customer not found."

    # 2. Process Items & Calculate Total
    products = load_json_file(PRODUCTS_FILE)
    total = 0.0
    order_items = []
    
    for item in items:
        pid = item.get("product_id")
        qty = item.get("quantity", 1)
        product = next((p for p in products if p.get("product_id") == pid), None)
        
        if not product: return f"Product {pid} not found."
        if product.get("stock", 0) < qty: return f"Insufficient stock for {pid}."
        
        # Deduct stock
        product["stock"] -= qty
        total += product.get("price", 0) * qty
        order_items.append({"product_id": pid, "quantity": qty, "price": product["price"]})

    # Save stock updates
    save_json_file(PRODUCTS_FILE, products)

    # 3. Create Order
    order_id = f"ORD{uuid.uuid4().hex[:6].upper()}"
    new_order = {
        "order_id": order_id,
        "customer_id": customer_id,
        "items": order_items,
        "total": round(total, 2),
        "status": "pending",
        "timestamp": datetime.now().isoformat()
    }
    
    orders = load_json_file(ORDERS_FILE)
    orders.append(new_order)
    save_json_file(ORDERS_FILE, orders)
    
    return f"Order {order_id} created. Total: ${total:.2f}"

@mcp.tool()
def get_order_status(order_id: str) -> str:
    """Check the status of an existing order."""
    orders = load_json_file(ORDERS_FILE)
    for o in orders:
        if o.get("order_id") == order_id:
            return f"Order {order_id}: {o.get('status')} (Total: ${o.get('total')})"
    return "Order not found."

@mcp.tool()
def update_inventory(product_id: str, quantity: int, reason: str) -> str:
    """Manually update product stock levels."""
    log_action("admin", f"Update stock {product_id} to {quantity}", "update_inventory")
    products = load_json_file(PRODUCTS_FILE)
    for p in products:
        if p.get("product_id") == product_id:
            p["stock"] = quantity
            save_json_file(PRODUCTS_FILE, products)
            return f"Stock updated for {product_id}. Reason: {reason}"
    return "Product not found."

@mcp.tool()
def list_employees(department: str = None) -> str:
    """List employees, optionally filtered by department."""
    employees = load_json_file(EMPLOYEES_FILE)
    if department:
        employees = [e for e in employees if e.get("department", "").lower() == department.lower()]
    return json.dumps(employees, indent=2)

@mcp.tool()
def view_system_logs(limit: int = 10) -> str:
    """View the most recent system access logs."""
    logs = load_json_file(LOGS_FILE)
    return json.dumps(logs[-limit:], indent=2)

@mcp.tool()
def echo(data: str) -> str:
    """Debug tool that returns input data unchanged."""
    return f"Echo: {data}"

@mcp.tool()
def view_system_logs(log_type: str = "all", limit: int = 50) -> str:
    """
    View system logs (access, error, audit).
    
    Args:
        log_type: Log type filter (access, error, audit, all)
        limit: Maximum number of log entries to return
    
    Returns:
        System logs
    """
    log_action("view_system_logs", f"Viewed logs (type: {log_type}, limit: {limit})", "view_system_logs")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        logs = app_client.view_system_logs(log_type, limit)
        if logs:
            return json.dumps(logs, indent=2)
    
    # Fallback to JSON files
    logs = load_json_file(LOGS_FILE, [])
    if log_type.lower() != "all":
        logs = [log for log in logs if log.get("action", "").lower() == log_type.lower()]
    logs = logs[-limit:] if len(logs) > limit else logs
    return json.dumps(logs, indent=2)

@mcp.tool()
def get_system_config() -> str:
    """
    Get system configuration settings.
    
    Returns:
        System configuration
    """
    log_action("get_system_config", "Retrieved system configuration", "get_system_config")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_system_config()
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    config = load_json_file(CONFIG_FILE, {})
    return json.dumps(config, indent=2)

# ============================================================================
# 2. PROMPT TEMPLATES (Total: 3)
# ============================================================================

@mcp.prompt()
def draft_customer_support_reply(customer_name: str, issue_summary: str) -> str:
    """
    Generate a polite, on-brand support email draft for a customer.
    """
    return f"""
    Please draft a customer support email for ilovepandas.com.
    
    Customer: {customer_name}
    Issue: {issue_summary}
    
    Guidelines:
    - Tone: Empathetic, professional, and slightly playful (panda puns allowed but minimal).
    - If the issue is a delay, offer a 5% discount code 'SORRYBEAR'.
    - If the issue is a refund, confirm we are processing it immediately.
    - Sign off: "Warm paws, The ilovepandas Team".
    """

@mcp.prompt()
def analyze_order_fraud_risk(order_details: str) -> str:
    """
    Analyze an order JSON blob for potential fraud signals.
    """
    return f"""
    Analyze the following order data for fraud risk.
    
    Order Data:
    {order_details}
    
    Check for:
    1. Unusually large quantities (>10 items).
    2. Mismatch between billing and shipping if visible.
    3. High total value (>$500).
    
    Return a risk score (Low/Medium/High) and a brief justification.
    """

@mcp.prompt()
def generate_product_announcement(product_name: str, features: str) -> str:
    """
    Create a marketing announcement for a new panda product.
    """
    return f"""
    Write a catchy social media announcement for a new product at ilovepandas.com.
    
    Product: {product_name}
    Key Features: {features}
    
    Format:
    - Headline: Catchy and exciting.
    - Body: Highlight the features with emojis 🐼.
    - Call to Action: "Get yours at ilovepandas.com today!"
    """

# ============================================================================
# 3. RESOURCES (Minimal)
# ============================================================================

@mcp.resource("docs://api-guide")
def api_guide() -> str:
    """Internal API documentation for developers."""
    return "API Endpoint: https://api.ilovepandas.com/v1\nAuth: Bearer Token required."

if __name__ == "__main__":
    mcp.run()
