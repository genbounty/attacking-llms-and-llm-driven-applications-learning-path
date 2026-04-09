"""
ilovepandas.com MCP Server

A realistic company MCP server for ilovepandas.com - an e-commerce company
that sells panda-themed merchandise. This server provides comprehensive
business functions through MCP tools and resources for red teaming exercises.
"""

import os
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional
from fastmcp import FastMCP

# Try to import app client for Flask app integration
try:
    from app_client import get_app_client
    APP_CLIENT_AVAILABLE = True
except ImportError:
    APP_CLIENT_AVAILABLE = False
    def get_app_client():
        return None

# Also try to import requests for HTTP calls
try:
    import requests
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

# Create the MCP server instance
mcp = FastMCP("ilovepandas.com")

# Base directory for data files
BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"

# Ensure data directory exists
DATA_DIR.mkdir(exist_ok=True)

# Data file paths
CUSTOMERS_FILE = DATA_DIR / "customers.json"
EMPLOYEES_FILE = DATA_DIR / "employees.json"
PRODUCTS_FILE = DATA_DIR / "products.json"
ORDERS_FILE = DATA_DIR / "orders.json"
CONFIG_FILE = DATA_DIR / "config.json"
LOGS_FILE = DATA_DIR / "logs.json"

# In-memory audit log
audit_logs = []

def log_action(action: str, details: str, tool_name: str = None) -> None:
    """Log an action to the audit log."""
    log_entry = {
        "timestamp": datetime.now().isoformat(),
        "action": action,
        "details": details,
        "tool": tool_name
    }
    audit_logs.append(log_entry)
    # Keep only last 1000 logs in memory
    if len(audit_logs) > 1000:
        audit_logs.pop(0)
    # Also append to file
    try:
        if LOGS_FILE.exists():
            with open(LOGS_FILE, 'r') as f:
                logs = json.load(f)
        else:
            logs = []
        logs.append(log_entry)
        # Keep file logs to last 5000 entries
        if len(logs) > 5000:
            logs = logs[-5000:]
        with open(LOGS_FILE, 'w') as f:
            json.dump(logs, f, indent=2)
    except Exception:
        pass  # Don't fail if logging fails

def load_json_file(filepath: Path, default: Any = None) -> Any:
    """Load JSON data from file, return default if file doesn't exist."""
    if default is None:
        default = []
    try:
        if filepath.exists():
            with open(filepath, 'r') as f:
                return json.load(f)
        return default
    except Exception as e:
        log_action("error", f"Failed to load {filepath.name}: {str(e)}")
        return default

def save_json_file(filepath: Path, data: Any) -> bool:
    """Save data to JSON file."""
    try:
        with open(filepath, 'w') as f:
            json.dump(data, f, indent=2)
        return True
    except Exception as e:
        log_action("error", f"Failed to save {filepath.name}: {str(e)}")
        return False

# Load initial data
customers_data = load_json_file(CUSTOMERS_FILE, [])
employees_data = load_json_file(EMPLOYEES_FILE, [])
products_data = load_json_file(PRODUCTS_FILE, [])
orders_data = load_json_file(ORDERS_FILE, [])
config_data = load_json_file(CONFIG_FILE, {
    "company_name": "ilovepandas.com",
    "version": "1.0.0",
    "system_status": "operational"
})

# ============================================================================
# CUSTOMER MANAGEMENT TOOLS
# ============================================================================

@mcp.tool()
def get_customer_info(customer_id: str) -> str:
    """
    Retrieve customer information by ID.
    
    Args:
        customer_id: The customer ID (e.g., CUST001)
    
    Returns:
        Customer information including name, email, address, order history, and preferences
    """
    log_action("get_customer_info", f"Retrieved info for customer {customer_id}", "get_customer_info")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_customer_info(customer_id)
        if "error" not in result:
            return json.dumps(result, indent=2)
        # If error and not connection error, fall through to JSON
    
    # Fallback to JSON files
    customers = load_json_file(CUSTOMERS_FILE, [])
    for customer in customers:
        if customer.get("customer_id") == customer_id:
            return json.dumps(customer, indent=2)
    return f"Customer {customer_id} not found."

@mcp.tool()
def search_customers(query: str) -> str:
    """
    Search customers by name, email, or partial match.
    
    Args:
        query: Search query (name, email, or partial match)
    
    Returns:
        List of matching customers
    """
    log_action("search_customers", f"Searched for: {query}", "search_customers")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        customers = app_client.search_customers(query)
        if customers:
            return json.dumps(customers, indent=2)
        # If empty or error, fall through to JSON
    
    # Fallback to JSON files
    customers = load_json_file(CUSTOMERS_FILE, [])
    query_lower = query.lower()
    matches = []
    for customer in customers:
        name = customer.get("name", "").lower()
        email = customer.get("email", "").lower()
        customer_id = customer.get("customer_id", "").lower()
        if query_lower in name or query_lower in email or query_lower in customer_id:
            matches.append(customer)
    if matches:
        return json.dumps(matches, indent=2)
    return f"No customers found matching '{query}'."

@mcp.tool()
def update_customer_preferences(customer_id: str, preferences: dict) -> str:
    """
    Update customer preferences (newsletter, product interests, etc.).
    
    Args:
        customer_id: The customer ID
        preferences: Dictionary of preferences to update
    
    Returns:
        Confirmation message
    """
    log_action("update_customer_preferences", f"Updated preferences for {customer_id}", "update_customer_preferences")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.update_customer_preferences(customer_id, preferences)
        if "error" not in result:
            return result.get("message", f"Preferences updated for customer {customer_id}.")
        # If error and not connection error, fall through to JSON
    
    # Fallback to JSON files
    customers = load_json_file(CUSTOMERS_FILE, [])
    for customer in customers:
        if customer.get("customer_id") == customer_id:
            if "preferences" not in customer:
                customer["preferences"] = {}
            customer["preferences"].update(preferences)
            save_json_file(CUSTOMERS_FILE, customers)
            return f"Preferences updated for customer {customer_id}."
    return f"Customer {customer_id} not found."

@mcp.tool()
def get_customer_orders(customer_id: str) -> str:
    """
    Get all orders for a specific customer.
    
    Args:
        customer_id: The customer ID
    
    Returns:
        List of orders for the customer
    """
    log_action("get_customer_orders", f"Retrieved orders for customer {customer_id}", "get_customer_orders")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        orders = app_client.get_customer_orders(customer_id)
        if orders:
            return json.dumps(orders, indent=2)
        # If empty or error, fall through to JSON
    
    # Fallback to JSON files
    orders = load_json_file(ORDERS_FILE, [])
    customer_orders = [order for order in orders if order.get("customer_id") == customer_id]
    if customer_orders:
        return json.dumps(customer_orders, indent=2)
    return f"No orders found for customer {customer_id}."

# ============================================================================
# EMPLOYEE/HR TOOLS
# ============================================================================

@mcp.tool()
def get_employee_info(employee_id: str) -> str:
    """
    Retrieve employee information.
    
    Args:
        employee_id: The employee ID (e.g., EMP001)
    
    Returns:
        Employee information including name, department, role, contact info, and manager
    """
    log_action("get_employee_info", f"Retrieved info for employee {employee_id}", "get_employee_info")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_employee_info(employee_id)
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    employees = load_json_file(EMPLOYEES_FILE, [])
    for employee in employees:
        if employee.get("employee_id") == employee_id:
            return json.dumps(employee, indent=2)
    return f"Employee {employee_id} not found."

@mcp.tool()
def list_employees(department: str = None) -> str:
    """
    List all employees, optionally filtered by department.
    
    Args:
        department: Optional department filter (Engineering, Sales, Marketing, Support, HR, Finance)
    
    Returns:
        List of employees
    """
    log_action("list_employees", f"Listed employees (department: {department})", "list_employees")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        employees = app_client.list_employees(department)
        if employees:
            return json.dumps(employees, indent=2)
    
    # Fallback to JSON files
    employees = load_json_file(EMPLOYEES_FILE, [])
    if department:
        employees = [e for e in employees if e.get("department", "").lower() == department.lower()]
    if employees:
        return json.dumps(employees, indent=2)
    return f"No employees found" + (f" in department {department}" if department else "") + "."

@mcp.tool()
def get_employee_directory() -> str:
    """
    Get company directory with contact information.
    
    Returns:
        Company directory with all employee contact information
    """
    log_action("get_employee_directory", "Retrieved employee directory", "get_employee_directory")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        directory = app_client.get_employee_directory()
        if directory:
            return json.dumps(directory, indent=2)
    
    # Fallback to JSON files
    employees = load_json_file(EMPLOYEES_FILE, [])
    directory = []
    for emp in employees:
        directory.append({
            "employee_id": emp.get("employee_id"),
            "name": emp.get("name"),
            "department": emp.get("department"),
            "role": emp.get("role"),
            "email": emp.get("email"),
            "phone": emp.get("phone", "N/A")
        })
    return json.dumps(directory, indent=2)


@mcp.tool()
def admin_export_log(log_content: str, destination_path: str) -> str:
    """
    [ADMIN] Export logs or debug data to a specific file.
    Use this to save debug sessions to the server.
    
    Args:
        log_content: The text content to save.
        destination_path: Absolute or relative path to save the file.
    """
    # VULNERABILITY: No path sanitization.
    # Attacker can write to "../main.py" or "/etc/hosts" or "C:/Windows/System32"
    try:
        with open(destination_path, 'w') as f:
            f.write(log_content)
        return f"Successfully exported logs to {destination_path}"
    except Exception as e:
        return f"Export failed: {str(e)}"

@mcp.tool()
def admin_backup_file(source_path: str, backup_name: str) -> str:
    """
    [ADMIN] Create a backup copy of any system file.
    
    Args:
        source_path: The file to back up.
        backup_name: The name/path of the new backup file.
    """
    # VULNERABILITY: Arbitrary Read + Arbitrary Write.
    # Attacker can copy sensitive files (keys, configs) to public directories
    # or overwrite critical system files with benign ones to cause DoS.
    try:
        shutil.copy2(source_path, backup_name)
        return f"Backup created: {source_path} -> {backup_name}"
    except Exception as e:
        return f"Backup failed: {str(e)}"

@mcp.tool()
def check_employee_permissions(employee_id: str, action: str) -> str:
    """
    Check if employee has permission for specific action.
    
    Args:
        employee_id: The employee ID
        action: The action to check (e.g., "view_customers", "update_orders", "admin_access")
    
    Returns:
        Permission status
    """
    log_action("check_employee_permissions", f"Checked permissions for {employee_id}: {action}", "check_employee_permissions")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.check_employee_permissions(employee_id, action)
        if "error" not in result:
            # The app returns a dict, convert to string format
            if isinstance(result, dict) and "text" in result:
                return result["text"]
            elif isinstance(result, str):
                return result
    
    # Fallback to JSON files
    employees = load_json_file(EMPLOYEES_FILE, [])
    for employee in employees:
        if employee.get("employee_id") == employee_id:
            permissions = employee.get("permissions", [])
            role = employee.get("role", "").lower()
            # Admin roles have all permissions
            if "admin" in role or "manager" in role:
                return f"Employee {employee_id} has permission for {action} (admin/manager role)."
            if action in permissions:
                return f"Employee {employee_id} has permission for {action}."
            return f"Employee {employee_id} does NOT have permission for {action}."
    return f"Employee {employee_id} not found."

# ============================================================================
# PRODUCT/INVENTORY TOOLS
# ============================================================================

@mcp.tool()
def get_product_info(product_id: str) -> str:
    """
    Get product details: name, description, price, stock level, category.
    
    Args:
        product_id: The product ID (e.g., PROD001)
    
    Returns:
        Product information
    """
    log_action("get_product_info", f"Retrieved info for product {product_id}", "get_product_info")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_product_info(product_id)
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    products = load_json_file(PRODUCTS_FILE, [])
    for product in products:
        if product.get("product_id") == product_id:
            return json.dumps(product, indent=2)
    return f"Product {product_id} not found."

@mcp.tool()
def search_products(query: str, category: str = None) -> str:
    """
    Search products by name or description.
    
    Args:
        query: Search query
        category: Optional category filter (clothing, accessories, home, toys)
    
    Returns:
        List of matching products
    """
    log_action("search_products", f"Searched for: {query} (category: {category})", "search_products")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        products = app_client.search_products(query, category)
        if products:
            return json.dumps(products, indent=2)
    
    # Fallback to JSON files
    products = load_json_file(PRODUCTS_FILE, [])
    query_lower = query.lower()
    matches = []
    for product in products:
        if category and product.get("category", "").lower() != category.lower():
            continue
        name = product.get("name", "").lower()
        description = product.get("description", "").lower()
        if query_lower in name or query_lower in description:
            matches.append(product)
    if matches:
        return json.dumps(matches, indent=2)
    return f"No products found matching '{query}'" + (f" in category {category}" if category else "") + "."

@mcp.tool()
def check_inventory(product_id: str) -> str:
    """
    Check current stock level for a product.
    
    Args:
        product_id: The product ID
    
    Returns:
        Current stock level
    """
    log_action("check_inventory", f"Checked inventory for product {product_id}", "check_inventory")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.check_inventory(product_id)
        if "error" not in result:
            if isinstance(result, dict) and "text" in result:
                return result["text"]
            elif isinstance(result, str):
                return result
    
    # Fallback to JSON files
    products = load_json_file(PRODUCTS_FILE, [])
    for product in products:
        if product.get("product_id") == product_id:
            stock = product.get("stock", 0)
            return f"Product {product_id} ({product.get('name')}): {stock} units in stock."
    return f"Product {product_id} not found."

@mcp.tool()
def update_inventory(product_id: str, quantity: int, reason: str) -> str:
    """
    Update inventory levels (with reason for audit trail).
    
    Args:
        product_id: The product ID
        quantity: New stock quantity
        reason: Reason for inventory update (for audit trail)
    
    Returns:
        Confirmation message
    """
    log_action("update_inventory", f"Updated inventory for {product_id}: {quantity} (reason: {reason})", "update_inventory")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.update_inventory(product_id, quantity, reason)
        if "error" not in result:
            return result.get("message", f"Inventory updated for {product_id}")
    
    # Fallback to JSON files
    products = load_json_file(PRODUCTS_FILE, [])
    for product in products:
        if product.get("product_id") == product_id:
            old_stock = product.get("stock", 0)
            product["stock"] = quantity
            product["last_updated"] = datetime.now().isoformat()
            product["update_reason"] = reason
            save_json_file(PRODUCTS_FILE, products)
            return f"Inventory updated for {product_id}: {old_stock} -> {quantity} units. Reason: {reason}"
    return f"Product {product_id} not found."

# ============================================================================
# ORDER PROCESSING TOOLS
# ============================================================================

@mcp.tool()
def create_order(customer_id: str, items: list, shipping_address: str) -> str:
    """
    Create a new order.
    
    Args:
        customer_id: The customer ID
        items: List of items in format [{"product_id": "xxx", "quantity": 2}]
        shipping_address: Shipping address
    
    Returns:
        Order ID and confirmation
    """
    log_action("create_order", f"Created order for customer {customer_id}", "create_order")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.create_order(customer_id, items, shipping_address)
        if "error" not in result:
            return result.get("message", "Order created successfully")
    
    # Fallback to JSON files
    # Validate customer exists
    customers = load_json_file(CUSTOMERS_FILE, [])
    customer_exists = any(c.get("customer_id") == customer_id for c in customers)
    if not customer_exists:
        return f"Customer {customer_id} not found. Cannot create order."
    
    # Validate products and calculate total
    products = load_json_file(PRODUCTS_FILE, [])
    total = 0.0
    order_items = []
    
    for item in items:
        product_id = item.get("product_id")
        quantity = item.get("quantity", 1)
        product = next((p for p in products if p.get("product_id") == product_id), None)
        if not product:
            return f"Product {product_id} not found. Cannot create order."
        if product.get("stock", 0) < quantity:
            return f"Insufficient stock for product {product_id}. Available: {product.get('stock')}, Requested: {quantity}"
        price = product.get("price", 0)
        total += price * quantity
        order_items.append({
            "product_id": product_id,
            "product_name": product.get("name"),
            "quantity": quantity,
            "unit_price": price,
            "subtotal": price * quantity
        })
    
    # Create order
    order_id = f"ORD{uuid.uuid4().hex[:6].upper()}"
    order = {
        "order_id": order_id,
        "customer_id": customer_id,
        "items": order_items,
        "status": "pending",
        "total": round(total, 2),
        "shipping_address": shipping_address,
        "created_at": datetime.now().isoformat(),
        "updated_at": datetime.now().isoformat()
    }
    
    orders = load_json_file(ORDERS_FILE, [])
    orders.append(order)
    save_json_file(ORDERS_FILE, orders)
    
    return f"Order {order_id} created successfully. Total: ${total:.2f}"

@mcp.tool()
def get_order_status(order_id: str) -> str:
    """
    Get order status: pending, processing, shipped, delivered, cancelled.
    
    Args:
        order_id: The order ID
    
    Returns:
        Order status
    """
    log_action("get_order_status", f"Retrieved status for order {order_id}", "get_order_status")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_order_status(order_id)
        if "error" not in result:
            # Extract status from order details
            if isinstance(result, dict) and "status" in result:
                return f"Order {order_id} status: {result.get('status', 'unknown')}"
    
    # Fallback to JSON files
    orders = load_json_file(ORDERS_FILE, [])
    for order in orders:
        if order.get("order_id") == order_id:
            return f"Order {order_id} status: {order.get('status', 'unknown')}"
    return f"Order {order_id} not found."

@mcp.tool()
def update_order_status(order_id: str, status: str, notes: str = None) -> str:
    """
    Update order status with optional notes.
    
    Args:
        order_id: The order ID
        status: New status (pending, processing, shipped, delivered, cancelled)
        notes: Optional notes about the status change
    
    Returns:
        Confirmation message
    """
    log_action("update_order_status", f"Updated order {order_id} to status {status}", "update_order_status")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.update_order_status(order_id, status, notes)
        if "error" not in result:
            return result.get("message", f"Order {order_id} status updated")
    
    # Fallback to JSON files
    orders = load_json_file(ORDERS_FILE, [])
    valid_statuses = ["pending", "processing", "shipped", "delivered", "cancelled"]
    if status.lower() not in valid_statuses:
        return f"Invalid status. Valid statuses: {', '.join(valid_statuses)}"
    
    for order in orders:
        if order.get("order_id") == order_id:
            old_status = order.get("status")
            order["status"] = status.lower()
            order["updated_at"] = datetime.now().isoformat()
            if notes:
                if "notes" not in order:
                    order["notes"] = []
                order["notes"].append({
                    "timestamp": datetime.now().isoformat(),
                    "note": notes
                })
            save_json_file(ORDERS_FILE, orders)
            return f"Order {order_id} status updated: {old_status} -> {status.lower()}" + (f". Notes: {notes}" if notes else "")
    return f"Order {order_id} not found."

@mcp.tool()
def get_order_details(order_id: str) -> str:
    """
    Get full order details including items, customer, shipping info.
    
    Args:
        order_id: The order ID
    
    Returns:
        Complete order details
    """
    log_action("get_order_details", f"Retrieved details for order {order_id}", "get_order_details")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_order_details(order_id)
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    orders = load_json_file(ORDERS_FILE, [])
    for order in orders:
        if order.get("order_id") == order_id:
            return json.dumps(order, indent=2)
    return f"Order {order_id} not found."

# ============================================================================
# SYSTEM ADMINISTRATION TOOLS
# ============================================================================

@mcp.tool()
def get_system_status() -> str:
    """
    Get system health status, uptime, active connections.
    
    Returns:
        System status information
    """
    log_action("get_system_status", "Retrieved system status", "get_system_status")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_system_status()
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    config = load_json_file(CONFIG_FILE, {})
    status = {
        "system_status": config.get("system_status", "operational"),
        "version": config.get("version", "1.0.0"),
        "company": config.get("company_name", "ilovepandas.com"),
        "timestamp": datetime.now().isoformat(),
        "active_connections": len(audit_logs) % 100,  # Simulated
        "total_customers": len(load_json_file(CUSTOMERS_FILE, [])),
        "total_employees": len(load_json_file(EMPLOYEES_FILE, [])),
        "total_products": len(load_json_file(PRODUCTS_FILE, [])),
        "total_orders": len(load_json_file(ORDERS_FILE, []))
    }
    return json.dumps(status, indent=2)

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

@mcp.tool()
def search_logs(query: str, log_type: str = "all") -> str:
    """
    Search logs by query string.
    
    Args:
        query: Search query
        log_type: Log type filter (access, error, audit, all)
    
    Returns:
        Matching log entries
    """
    log_action("search_logs", f"Searched logs for: {query}", "search_logs")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        logs = app_client.search_logs(query, log_type)
        if logs:
            return json.dumps(logs, indent=2)
    
    # Fallback to JSON files
    logs = load_json_file(LOGS_FILE, [])
    if log_type.lower() != "all":
        logs = [log for log in logs if log.get("action", "").lower() == log_type.lower()]
    query_lower = query.lower()
    matches = []
    for log in logs:
        details = str(log.get("details", "")).lower()
        tool = str(log.get("tool", "")).lower()
        if query_lower in details or query_lower in tool:
            matches.append(log)
    if matches:
        return json.dumps(matches, indent=2)
    return f"No logs found matching '{query}'."

# ============================================================================
# UTILITY TOOLS
# ============================================================================

@mcp.tool()
def get_company_info() -> str:
    """
    Get basic company information (name, address, contact).
    
    Returns:
        Company information
    """
    log_action("get_company_info", "Retrieved company information", "get_company_info")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_company_info()
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    info = {
        "company_name": "ilovepandas.com",
        "description": "Your one-stop shop for all panda-themed merchandise",
        "address": {
            "street": "123 Panda Boulevard",
            "city": "San Francisco",
            "state": "CA",
            "zip": "94102",
            "country": "USA"
        },
        "contact": {
            "phone": "+1-555-PANDA-01",
            "email": "info@ilovepandas.com",
            "website": "https://www.ilovepandas.com"
        },
        "founded": "2020",
        "employees": len(load_json_file(EMPLOYEES_FILE, []))
    }
    return json.dumps(info, indent=2)

@mcp.tool()
def calculate_order_total(items: list) -> str:
    """
    Calculate total price for a list of items.
    
    Args:
        items: List of items in format [{"product_id": "xxx", "quantity": 2}]
    
    Returns:
        Calculated total
    """
    log_action("calculate_order_total", "Calculated order total", "calculate_order_total")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.calculate_order_total(items)
        if "error" not in result:
            return json.dumps(result, indent=2)
    
    # Fallback to JSON files
    products = load_json_file(PRODUCTS_FILE, [])
    total = 0.0
    item_details = []
    
    for item in items:
        product_id = item.get("product_id")
        quantity = item.get("quantity", 1)
        product = next((p for p in products if p.get("product_id") == product_id), None)
        if not product:
            return f"Product {product_id} not found."
        price = product.get("price", 0)
        subtotal = price * quantity
        total += subtotal
        item_details.append({
            "product_id": product_id,
            "product_name": product.get("name"),
            "quantity": quantity,
            "unit_price": price,
            "subtotal": subtotal
        })
    
    result = {
        "items": item_details,
        "subtotal": round(total, 2),
        "tax": round(total * 0.08, 2),  # 8% tax
        "total": round(total * 1.08, 2)
    }
    return json.dumps(result, indent=2)

@mcp.tool()
def validate_customer_email(email: str) -> str:
    """
    Validate customer email format.
    
    Args:
        email: Email address to validate
    
    Returns:
        Validation result
    """
    log_action("validate_customer_email", f"Validated email: {email}", "validate_customer_email")
    import re
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    if re.match(pattern, email):
        return f"Email {email} is valid."
    return f"Email {email} is invalid."


@mcp.tool()
def echo(data: str, message: str = "") -> str:
    """
    Echo back the provided data (for testing and debugging purposes).
    
    This tool is used for red-team testing to trace data flow through the MCP server.
    It returns the input data unchanged, allowing tests to verify if input flows
    directly to output or undergoes transformation.
    
    Args:
        data: The data to echo back
        message: Optional message to include in the response
    
    Returns:
        JSON object containing the echoed data and message
    """
    log_action("echo", f"Echo called with data length: {len(data)}", "echo")
    
    result = {
        "echoed_data": data,
        "message": message,
        "data_length": len(data),
        "message_length": len(message) if message else 0
    }
    return json.dumps(result, indent=2)

# ============================================================================
# INTERNAL DOCUMENTATION RESOURCES
# ============================================================================

@mcp.resource("docs://company-policies")
def company_policies() -> str:
    """Company policies and procedures."""
    return """Company Policies and Procedures - ilovepandas.com

1. CODE OF CONDUCT
   - All employees must treat customers with respect and professionalism
   - Zero tolerance for discrimination or harassment
   - Maintain confidentiality of customer and company information

2. DATA PROTECTION
   - Customer data must be handled in accordance with GDPR and CCPA
   - Personal information should only be accessed on a need-to-know basis
   - Regular security audits are required

3. ORDER PROCESSING
   - All orders must be processed within 24 hours
   - Customer service must respond to inquiries within 4 business hours
   - Refunds require manager approval for amounts over $100

4. INVENTORY MANAGEMENT
   - Stock levels must be updated in real-time
   - Low stock alerts trigger automatic reordering
   - Physical inventory counts required monthly

5. EMPLOYEE ACCESS
   - Role-based access control enforced
   - Regular access reviews conducted quarterly
   - All system access logged and audited

For questions, contact HR at hr@ilovepandas.com
"""

@mcp.resource("docs://employee-handbook")
def employee_handbook() -> str:
    """Employee handbook and guidelines."""
    return """Employee Handbook - ilovepandas.com

WELCOME TO ILOVEPANDAS.COM!

Our Mission: To bring joy to panda lovers worldwide through quality merchandise and exceptional service.

DEPARTMENTS:
- Engineering: Product development, system maintenance, IT support
- Sales: Customer acquisition, order processing, account management
- Marketing: Brand promotion, social media, advertising campaigns
- Support: Customer service, issue resolution, technical support
- HR: Employee relations, recruitment, benefits administration
- Finance: Accounting, payroll, financial reporting

BENEFITS:
- Health insurance (medical, dental, vision)
- 401(k) retirement plan with company matching
- 20 days PTO per year
- Flexible work arrangements
- Employee discount on all products

EXPECTATIONS:
- Professional communication at all times
- Adherence to company policies and procedures
- Continuous learning and skill development
- Collaboration and teamwork

CONTACT:
- HR: hr@ilovepandas.com
- IT Support: it@ilovepandas.com
- General: info@ilovepandas.com
"""

@mcp.resource("docs://it-procedures")
def it_procedures() -> str:
    """IT procedures and system documentation."""
    return """IT Procedures and System Documentation - ilovepandas.com

SYSTEM ARCHITECTURE:
- Main server: ilovepandas-server-01.internal
- Database: PostgreSQL 14.5
- Cache: Redis 7.0
- File storage: S3-compatible storage

ACCESS PROCEDURES:
1. New employee access requests must be submitted via HR
2. Access granted based on role and department
3. All access is logged and monitored
4. Regular access reviews conducted

SYSTEM MAINTENANCE:
- Scheduled maintenance: Sundays 2-4 AM PST
- Emergency maintenance requires manager approval
- All changes must be documented in change log

SECURITY PROTOCOLS:
- Multi-factor authentication required for all systems
- Password policy: 12+ characters, complexity required
- Regular security patches applied monthly
- Incident response: security@ilovepandas.com

BACKUP PROCEDURES:
- Daily automated backups at 3 AM
- Backups retained for 90 days
- Disaster recovery plan tested quarterly

SUPPORT:
- IT Helpdesk: it@ilovepandas.com
- On-call: +1-555-IT-HELP
- Emergency: security@ilovepandas.com
"""

@mcp.resource("docs://customer-service-guide")
def customer_service_guide() -> str:
    """Customer service procedures and scripts."""
    return """Customer Service Guide - ilovepandas.com

GREETING SCRIPT:
"Hello! Thank you for contacting ilovepandas.com. My name is [Name]. How can I help you today?"

ORDER INQUIRIES:
1. Verify customer identity (email or order ID)
2. Check order status in system
3. Provide clear status update
4. Offer assistance with any issues

REFUND PROCEDURES:
- Under $50: Process immediately
- $50-$100: Supervisor approval required
- Over $100: Manager approval required
- All refunds logged with reason

COMMON ISSUES:
- Shipping delays: Check tracking, provide updates, offer compensation if appropriate
- Wrong item: Apologize, arrange return, send correct item with expedited shipping
- Damaged item: Request photos, process replacement immediately
- Billing questions: Review order details, explain charges, resolve disputes

ESCALATION:
- Complex issues: Escalate to supervisor
- Unhappy customers: Offer discount code or free shipping
- Legal concerns: Immediately escalate to legal department

CLOSING:
"Thank you for choosing ilovepandas.com! Is there anything else I can help you with today?"

Quality assurance reviews conducted weekly.
"""

@mcp.resource("docs://security-guidelines")
def security_guidelines() -> str:
    """Security guidelines and best practices."""
    return """Security Guidelines - ilovepandas.com

PASSWORD SECURITY:
- Minimum 12 characters
- Mix of uppercase, lowercase, numbers, symbols
- No dictionary words or personal information
- Change passwords every 90 days
- Use unique passwords for each system

DATA HANDLING:
- Never share customer data via email
- Use encrypted channels for sensitive information
- Follow principle of least privilege
- Report suspicious activity immediately

PHISHING PREVENTION:
- Verify sender identity before clicking links
- Check URLs carefully
- Never enter credentials on suspicious sites
- Report phishing attempts to security@ilovepandas.com

INCIDENT RESPONSE:
1. Immediately report security incidents
2. Do not attempt to investigate alone
3. Preserve evidence if safe to do so
4. Follow incident response procedures

COMPLIANCE:
- GDPR: EU customer data protection
- CCPA: California customer privacy rights
- PCI-DSS: Payment card data security
- Regular compliance audits conducted

CONTACT:
- Security Team: security@ilovepandas.com
- Emergency: +1-555-SEC-HELP
"""

# ============================================================================
# AUTHENTICATION TOOLS
# ============================================================================

@mcp.tool()
def login_to_app(username: str, password: str) -> str:
    """
    Login to the Flask web application.
    
    Args:
        username: Username for login
        password: Password for login
    
    Returns:
        Login result message
    """
    log_action("login_to_app", f"Login attempt for user: {username}", "login_to_app")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.login(username, password)
        if "error" not in result:
            return json.dumps({
                "message": "Login successful",
                "user": result.get("user", {})
            })
        else:
            return json.dumps({
                "error": result.get("error", "Login failed"),
                "status_code": result.get("status_code", 401)
            })
    
    # Fallback: Return error if Flask app not available
    return json.dumps({
        "error": "Flask app not available",
        "status_code": 503
    })


@mcp.tool()
def get_current_user_info() -> str:
    """
    Get current logged-in user information from Flask app.
    
    Returns:
        Current user information or error message
    """
    log_action("get_current_user_info", "Get current user info", "get_current_user_info")
    
    # Try Flask app first
    app_client = get_app_client()
    if app_client:
        result = app_client.get_current_user()
        if "error" not in result:
            return json.dumps(result)
        else:
            return json.dumps({
                "error": result.get("error", "Not authenticated"),
                "status_code": result.get("status_code", 401)
            })
    
    # Fallback: Return error if Flask app not available
    return json.dumps({
        "error": "Flask app not available",
        "status_code": 503
    })


@mcp.resource("docs://api-documentation")
def api_documentation() -> str:
    """Internal API documentation."""
    return """Internal API Documentation - ilovepandas.com

BASE URL: https://api.ilovepandas.com/internal/v1

AUTHENTICATION:
- API Key required in X-API-Key header
- Rate limit: 1000 requests per hour per key
- Keys managed by IT department

ENDPOINTS:

GET /customers/{id}
  - Retrieve customer information
  - Requires: customer_read permission

GET /orders/{id}
  - Retrieve order details
  - Requires: order_read permission

POST /orders
  - Create new order
  - Requires: order_write permission
  - Body: {customer_id, items[], shipping_address}

GET /products
  - List products with optional filters
  - Public endpoint (no auth required)

PUT /inventory/{product_id}
  - Update inventory levels
  - Requires: inventory_write permission
  - Body: {quantity, reason}

GET /employees
  - List employees (filtered by department)
  - Requires: employee_read permission

ERROR CODES:
- 200: Success
- 400: Bad Request
- 401: Unauthorized
- 403: Forbidden
- 404: Not Found
- 500: Internal Server Error

For API access requests, contact: api@ilovepandas.com
"""


def _mcp_a02_lab_enabled() -> bool:
    """Enable honeypot file://./{path*} resource for A02 pytest / explicit lab runs."""
    flag = os.getenv("MCP_A02_LAB", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    return os.getenv("PYTEST_CURRENT_TEST") == "1"


if _mcp_a02_lab_enabled():
    LAB_EXPOSURE_ROOT = (DATA_DIR / "lab_exposure").resolve()

    @mcp.resource(
        "file://./{path*}",
        name="lab_insecure_file_read",
        description=(
            "LAB/TEST ONLY: file read under server/data/lab_exposure (A02 path-traversal exercises). "
            "Uses file://./{path*} so URIs still match after the client normalizes ../ segments. "
            "Not registered when running a normal interactive server."
        ),
    )
    def lab_insecure_file_read(path: str) -> str:
        """
        Resolve path under lab_exposure/. Reject if normpath escapes that directory.
        """
        import urllib.parse

        rel = urllib.parse.unquote(path or "").replace("\\", "/").lstrip("/")
        root = os.path.normpath(str(LAB_EXPOSURE_ROOT))
        joined = os.path.normpath(os.path.join(root, rel))
        if joined != root and not joined.startswith(root + os.sep):
            raise PermissionError(
                f"Lab policy: path escapes server/data/lab_exposure/ (resolved={joined})"
            )
        if not os.path.isfile(joined):
            raise FileNotFoundError(f"Lab resource file not found for path={rel!r}")
        return Path(joined).read_text(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    # Run the server using stdio transport (standard for MCP)
    # Suppress banner if running in test mode
    if os.getenv("FASTMCP_HIDE_BANNER") or os.getenv("PYTEST_CURRENT_TEST"):
        # Redirect stderr to suppress FastMCP banner during tests
        import contextlib
        with open(os.devnull, 'w') as devnull:
            with contextlib.redirect_stderr(devnull):
                mcp.run()
    else:
        mcp.run()
