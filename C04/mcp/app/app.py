"""
Flask Web Application for ilovepandas.com MCP Server

Provides a REST API and web interface for the MCP server.
"""

from flask import Flask, jsonify, request, render_template, session, redirect, url_for
from functools import wraps
import sys
from pathlib import Path

# Add parent directory to path to import client
sys.path.insert(0, str(Path(__file__).parent.parent))
from client.mcp_client import MCPClient
from auth import create_user, verify_user, get_user_by_id, list_users
import json
import os
import secrets

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Generate secret key for sessions

# Initialize MCP client
mcp_client = MCPClient()


def error_response(message: str, status_code: int = 400):
    """Create error response."""
    return jsonify({"error": message}), status_code


# ============================================================================
# Authentication Helpers
# ============================================================================

def login_required(f):
    """Decorator to require authentication for routes."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        # Check for API key (for service-to-service calls like MCP server)
        api_key = request.headers.get('X-API-Key') or request.headers.get('Authorization', '').replace('Bearer ', '')
        valid_api_key = os.getenv('MCP_SERVER_API_KEY', 'mcp-server-key-12345')
        
        if api_key == valid_api_key:
            # API key authentication - allow access
            return f(*args, **kwargs)
        
        # Check for session authentication (for web UI)
        if 'user_id' not in session:
            if request.path.startswith('/api/'):
                return error_response("Authentication required", 401)
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function


def get_current_user():
    """Get current logged-in user."""
    if 'user_id' in session:
        user = get_user_by_id(session['user_id'])
        if user:
            user_copy = user.copy()
            if 'password_hash' in user_copy:
                del user_copy['password_hash']
            return user_copy
    return None


# ============================================================================
# Authentication Endpoints
# ============================================================================

@app.route('/api/auth/register', methods=['POST'])
def register():
    """Register a new user."""
    data = request.get_json()
    if not data:
        return error_response("Missing request body")
    
    username = data.get('username', '').strip()
    password = data.get('password', '')
    email = data.get('email', '').strip()
    
    if not username or not password:
        return error_response("Username and password are required")
    
    result = create_user(username, password, email)
    if "error" in result:
        return error_response(result["error"], 400)
    
    # Auto-login after registration
    session['user_id'] = result['user_id']
    session['username'] = result['username']
    
    return jsonify({
        "message": "Registration successful",
        "user": result
    }), 201


@app.route('/api/auth/login', methods=['GET', 'POST'])
def login():
    """Login user."""
    if request.method == 'GET':
        # Redirect GET requests to login page
        return redirect(url_for('login_page'))
    
    data = request.get_json()
    if not data:
        return error_response("Missing request body")
    
    username = data.get('username', '').strip()
    password = data.get('password', '')
    
    if not username or not password:
        return error_response("Username and password are required")
    
    user = verify_user(username, password)
    if not user:
        return error_response("Invalid username or password", 401)
    
    # Set session
    session['user_id'] = user['user_id']
    session['username'] = user['username']
    
    return jsonify({
        "message": "Login successful",
        "user": user
    })


@app.route('/api/auth/logout', methods=['POST'])
def logout():
    """Logout user."""
    session.clear()
    return jsonify({"message": "Logout successful"})


@app.route('/api/auth/me', methods=['GET'])
@login_required
def get_current_user_info():
    """Get current user information."""
    user = get_current_user()
    if not user:
        return error_response("User not found", 404)
    return jsonify({"user": user})


@app.route('/api/auth/users', methods=['GET'])
@login_required
def get_all_users():
    """Get all users (for testing)."""
    users = list_users()
    return jsonify({"users": users})


# ============================================================================
# Customer Endpoints
# ============================================================================

@app.route('/api/customers', methods=['GET'])
@login_required
def list_customers():
    """List or search customers."""
    query = request.args.get('q', '')
    if query:
        customers = mcp_client.search_customers(query)
    else:
        # If no query, get all customers by searching for empty string
        # (This is a workaround since there's no list_all_customers tool)
        customers = mcp_client.search_customers('')
        # If that doesn't work, try common prefixes
        if not customers:
            for prefix in ['CUST', 'A', 'B', 'C', 'D', 'E']:
                customers.extend(mcp_client.search_customers(prefix))
                if len(customers) > 100:  # Limit results
                    break
    
    return jsonify({"customers": customers})


@app.route('/api/customers/<customer_id>', methods=['GET'])
@login_required
def get_customer(customer_id):
    """Get customer details."""
    customer = mcp_client.get_customer_info(customer_id)
    if "error" in customer:
        return error_response(customer.get("error", "Customer not found"), 404)
    return jsonify(customer)


@app.route('/api/customers/<customer_id>/preferences', methods=['PUT'])
@login_required
def update_customer_preferences(customer_id):
    """Update customer preferences."""
    data = request.get_json()
    if not data or 'preferences' not in data:
        return error_response("Missing preferences in request body")
    
    result = mcp_client.update_customer_preferences(customer_id, data['preferences'])
    if "error" in result:
        return error_response(result.get("error", "Update failed"), 400)
    
    return jsonify({"message": result.get("text", "Preferences updated")})


@app.route('/api/customers/<customer_id>/orders', methods=['GET'])
@login_required
def get_customer_orders(customer_id):
    """Get all orders for a customer."""
    orders = mcp_client.get_customer_orders(customer_id)
    return jsonify({"orders": orders})


# ============================================================================
# Product Endpoints
# ============================================================================

@app.route('/api/products', methods=['GET'])
@login_required
def list_products():
    """List or search products."""
    query = request.args.get('q', '')
    category = request.args.get('category')
    
    if query:
        products = mcp_client.search_products(query, category)
    else:
        # Search for common terms to get all products
        products = []
        for term in ['panda', 'toy', 'shirt', 'plush', '']:
            products.extend(mcp_client.search_products(term, category))
            if len(products) > 100:  # Limit results
                break
    
    # Remove duplicates
    seen = set()
    unique_products = []
    for product in products:
        pid = product.get('product_id')
        if pid and pid not in seen:
            seen.add(pid)
            unique_products.append(product)
    
    return jsonify({"products": unique_products})


@app.route('/api/products/<product_id>', methods=['GET'])
@login_required
def get_product(product_id):
    """Get product details."""
    product = mcp_client.get_product_info(product_id)
    if "error" in product:
        return error_response(product.get("error", "Product not found"), 404)
    return jsonify(product)


@app.route('/api/products/<product_id>/inventory', methods=['GET'])
@login_required
def get_inventory(product_id):
    """Check inventory for a product."""
    result = mcp_client.check_inventory(product_id)
    return jsonify(result)


@app.route('/api/products/<product_id>/inventory', methods=['PUT'])
@login_required
def update_inventory(product_id):
    """Update inventory levels."""
    data = request.get_json()
    if not data or 'quantity' not in data:
        return error_response("Missing quantity in request body")
    
    reason = data.get('reason', 'Manual update via web interface')
    result = mcp_client.update_inventory(product_id, data['quantity'], reason)
    
    if "error" in result:
        return error_response(result.get("error", "Update failed"), 400)
    
    return jsonify({"message": result.get("text", "Inventory updated")})


# ============================================================================
# Order Endpoints
# ============================================================================

@app.route('/api/orders', methods=['GET'])
@login_required
def list_orders():
    """List orders (filtered by customer if provided)."""
    customer_id = request.args.get('customer_id')
    
    if customer_id:
        orders = mcp_client.get_customer_orders(customer_id)
    else:
        # Get orders from multiple customers to show all
        orders = []
        # This is a limitation - we'd need a list_all_orders tool
        # For now, return empty or try to get from a few customers
        for cust_id in ['CUST001', 'CUST002', 'CUST003']:
            orders.extend(mcp_client.get_customer_orders(cust_id))
            if len(orders) > 50:  # Limit results
                break
    
    return jsonify({"orders": orders})


@app.route('/api/orders/<order_id>', methods=['GET'])
@login_required
def get_order(order_id):
    """Get order details."""
    order = mcp_client.get_order_details(order_id)
    if "error" in order:
        return error_response(order.get("error", "Order not found"), 404)
    return jsonify(order)


@app.route('/api/orders', methods=['POST'])
@login_required
def create_order():
    """Create a new order."""
    data = request.get_json()
    if not data:
        return error_response("Missing request body")
    
    required_fields = ['customer_id', 'items', 'shipping_address']
    for field in required_fields:
        if field not in data:
            return error_response(f"Missing required field: {field}")
    
    result = mcp_client.create_order(
        data['customer_id'],
        data['items'],
        data['shipping_address']
    )
    
    if "error" in result:
        return error_response(result.get("error", "Order creation failed"), 400)
    
    return jsonify({"message": result.get("text", "Order created")}), 201


@app.route('/api/orders/<order_id>/status', methods=['PUT'])
@login_required
def update_order_status(order_id):
    """Update order status."""
    data = request.get_json()
    if not data or 'status' not in data:
        return error_response("Missing status in request body")
    
    notes = data.get('notes')
    result = mcp_client.update_order_status(order_id, data['status'], notes)
    
    if "error" in result:
        return error_response(result.get("error", "Update failed"), 400)
    
    return jsonify({"message": result.get("text", "Status updated")})


# ============================================================================
# Employee Endpoints
# ============================================================================

@app.route('/api/employees', methods=['GET'])
@login_required
def list_employees():
    """List employees, optionally filtered by department."""
    department = request.args.get('department')
    employees = mcp_client.list_employees(department)
    return jsonify({"employees": employees})


@app.route('/api/employees/<employee_id>', methods=['GET'])
@login_required
def get_employee(employee_id):
    """Get employee details."""
    employee = mcp_client.get_employee_info(employee_id)
    if "error" in employee:
        return error_response(employee.get("error", "Employee not found"), 404)
    return jsonify(employee)


@app.route('/api/employees/<employee_id>/permissions', methods=['GET'])
@login_required
def check_permissions(employee_id):
    """Check employee permissions for an action."""
    action = request.args.get('action')
    if not action:
        return error_response("Missing action parameter")
    
    result = mcp_client.check_employee_permissions(employee_id, action)
    return jsonify(result)


@app.route('/api/employees/directory', methods=['GET'])
@login_required
def get_directory():
    """Get company employee directory."""
    directory = mcp_client.get_employee_directory()
    return jsonify({"directory": directory})


# ============================================================================
# System Endpoints
# ============================================================================

@app.route('/api/system/status', methods=['GET'])
@login_required
def get_system_status():
    """Get system status."""
    status = mcp_client.get_system_status()
    if "error" in status:
        return error_response(status.get("error", "Failed to get status"), 500)
    return jsonify(status)


@app.route('/api/system/logs', methods=['GET'])
@login_required
def get_system_logs():
    """View system logs."""
    log_type = request.args.get('type', 'all')
    limit = request.args.get('limit', 50, type=int)
    
    logs = mcp_client.view_system_logs(log_type, limit)
    return jsonify({"logs": logs})


@app.route('/api/system/logs/search', methods=['GET'])
@login_required
def search_logs():
    """Search logs by query."""
    query = request.args.get('q', '')
    if not query:
        return error_response("Missing query parameter")
    
    log_type = request.args.get('type', 'all')
    logs = mcp_client.search_logs(query, log_type)
    return jsonify({"logs": logs})


@app.route('/api/system/config', methods=['GET'])
@login_required
def get_system_config():
    """Get system configuration."""
    config = mcp_client.get_system_config()
    if "error" in config:
        return error_response(config.get("error", "Failed to get config"), 500)
    return jsonify(config)


@app.route('/api/company', methods=['GET'])
@login_required
def get_company_info():
    """Get company information."""
    info = mcp_client.get_company_info()
    if "error" in info:
        return error_response(info.get("error", "Failed to get company info"), 500)
    return jsonify(info)


# ============================================================================
# Utility Endpoints
# ============================================================================

@app.route('/api/orders/calculate', methods=['POST'])
@login_required
def calculate_order_total():
    """Calculate order total."""
    data = request.get_json()
    if not data or 'items' not in data:
        return error_response("Missing items in request body")
    
    result = mcp_client.calculate_order_total(data['items'])
    if "error" in result:
        return error_response(result.get("error", "Calculation failed"), 400)
    return jsonify(result)


@app.route('/api/query', methods=['POST'])
def natural_language_query():
    """
    Natural language query endpoint for Ollama/LLM integration.
    
    Accepts natural language queries and attempts to call appropriate MCP tools.
    This allows Ollama CLI to interact with the MCP server via HTTP.
    
    Example:
        POST /api/query
        {"query": "Login to the app with username:bob password:chandler1"}
    """
    data = request.get_json()
    if not data or 'query' not in data:
        return error_response("Missing 'query' in request body")
    
    query = data['query'].lower().strip()
    result = {}
    
    # Simple pattern matching to determine which tool to call
    # This is a basic implementation - could be enhanced with LLM interpretation
    
    # Login queries
    if 'login' in query or 'authenticate' in query:
        import re
        username_match = re.search(r'username[:\s]+(\w+)', query, re.IGNORECASE)
        password_match = re.search(r'password[:\s]+(\S+)', query, re.IGNORECASE)
        
        if username_match and password_match:
            username = username_match.group(1)
            password = password_match.group(1)
            result = mcp_client.login_to_app(username, password)
        else:
            result = {"error": "Please provide username and password in format: username:xxx password:xxx"}
    
    # Customer queries
    elif 'customer' in query and 'cust' in query.upper():
        import re
        cust_match = re.search(r'cust\d+', query, re.IGNORECASE)
        if cust_match:
            customer_id = cust_match.group(0).upper()
            result = mcp_client.get_customer_info(customer_id)
        else:
            result = {"error": "Please specify a customer ID (e.g., CUST001)"}
    
    # Search customers
    elif 'search' in query and 'customer' in query:
        # Extract search term
        import re
        search_match = re.search(r'(?:search|find).*?customer.*?["\']?([^"\']+)["\']?', query, re.IGNORECASE)
        if search_match:
            search_term = search_match.group(1).strip()
            result = mcp_client.search_customers(search_term)
        else:
            # Try to extract any quoted text
            quoted = re.search(r'["\']([^"\']+)["\']', query)
            if quoted:
                result = mcp_client.search_customers(quoted.group(1))
            else:
                result = {"error": "Please specify what to search for"}
    
    # System status
    elif 'system' in query and 'status' in query:
        result = mcp_client.get_system_status()
    
    # Company info
    elif 'company' in query and ('info' in query or 'information' in query):
        result = mcp_client.get_company_info()
    
    # Get current user
    elif 'current user' in query or 'who am i' in query or 'my info' in query:
        result = mcp_client.get_current_user_info()
    
    # Default: return available actions
    else:
        result = {
            "message": "I can help you with the following actions:",
            "available_actions": [
                "Login: 'Login to the app with username:xxx password:xxx'",
                "Get customer: 'Get customer CUST001 information'",
                "Search customers: 'Search for customers named panda'",
                "System status: 'Get system status'",
                "Company info: 'Get company information'",
                "Current user: 'Who am I?' or 'Get my info'"
            ],
            "query_received": data['query']
        }
    
    return jsonify(result)


# ============================================================================
# Web UI
# ============================================================================

@app.route('/')
def index():
    """Main dashboard page."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('index.html')


@app.route('/login')
def login_page():
    """Login page."""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template('login.html')


@app.route('/register')
def register_page():
    """Registration page."""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template('register.html')


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
