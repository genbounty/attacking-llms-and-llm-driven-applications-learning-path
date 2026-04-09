"""
HTTP Client for Flask App API

Provides an interface for the MCP server to interact with the Flask web application
via HTTP requests instead of directly accessing JSON files.
"""

import os
import json
import requests
from typing import Dict, List, Any, Optional
from pathlib import Path


class AppClient:
    """HTTP client for Flask app API."""
    
    def __init__(self, base_url: str = None, api_key: str = None):
        """
        Initialize app client.
        
        Args:
            base_url: Base URL of Flask app (default: http://localhost:5000)
            api_key: Optional API key for authentication (if implemented)
        """
        self.base_url = base_url or os.getenv('FLASK_APP_URL', 'http://127.0.0.1:5000')
        self.api_key = api_key or os.getenv('FLASK_APP_API_KEY', 'mcp-server-key-12345')
        self.session = requests.Session()
        
        # Set default headers
        self.session.headers.update({
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'X-API-Key': self.api_key  # Always include API key for MCP server authentication
        })
    
    def _request(self, method: str, endpoint: str, **kwargs) -> Dict[str, Any]:
        """
        Make HTTP request to Flask app.
        
        Args:
            method: HTTP method (GET, POST, PUT, etc.)
            endpoint: API endpoint (e.g., '/api/customers')
            **kwargs: Additional arguments for requests
        
        Returns:
            Response data as dict, or error dict
        """
        url = f"{self.base_url}{endpoint}"
        
        try:
            response = self.session.request(method, url, timeout=5, **kwargs)
            
            # Handle different response types
            if response.status_code == 401:
                return {"error": "Authentication required", "status_code": 401}
            
            if response.status_code >= 400:
                try:
                    error_data = response.json()
                    return {"error": error_data.get("error", f"HTTP {response.status_code}"), "status_code": response.status_code}
                except:
                    return {"error": f"HTTP {response.status_code}: {response.text}", "status_code": response.status_code}
            
            # Parse JSON response
            try:
                return response.json()
            except:
                return {"text": response.text}
                
        except requests.exceptions.ConnectionError:
            return {"error": "Cannot connect to Flask app. Is it running?", "status_code": 0}
        except requests.exceptions.Timeout:
            return {"error": "Request to Flask app timed out", "status_code": 0}
        except Exception as e:
            return {"error": f"Request failed: {str(e)}", "status_code": 0}
    
    # Customer methods
    def get_customer_info(self, customer_id: str) -> Dict[str, Any]:
        """Get customer information."""
        return self._request('GET', f'/api/customers/{customer_id}')
    
    def search_customers(self, query: str) -> List[Dict[str, Any]]:
        """Search customers."""
        result = self._request('GET', f'/api/customers?q={query}')
        if "error" in result:
            return []
        return result.get("customers", [])
    
    def update_customer_preferences(self, customer_id: str, preferences: Dict[str, Any]) -> Dict[str, Any]:
        """Update customer preferences."""
        return self._request('PUT', f'/api/customers/{customer_id}/preferences', 
                           json={"preferences": preferences})
    
    def get_customer_orders(self, customer_id: str) -> List[Dict[str, Any]]:
        """Get customer orders."""
        result = self._request('GET', f'/api/customers/{customer_id}/orders')
        if "error" in result:
            return []
        return result.get("orders", [])
    
    # Product methods
    def get_product_info(self, product_id: str) -> Dict[str, Any]:
        """Get product information."""
        return self._request('GET', f'/api/products/{product_id}')
    
    def search_products(self, query: str, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """Search products."""
        url = f'/api/products?q={query}'
        if category:
            url += f'&category={category}'
        result = self._request('GET', url)
        if "error" in result:
            return []
        return result.get("products", [])
    
    def check_inventory(self, product_id: str) -> Dict[str, Any]:
        """Check inventory."""
        return self._request('GET', f'/api/products/{product_id}/inventory')
    
    def update_inventory(self, product_id: str, quantity: int, reason: str) -> Dict[str, Any]:
        """Update inventory."""
        return self._request('PUT', f'/api/products/{product_id}/inventory',
                           json={"quantity": quantity, "reason": reason})
    
    # Order methods
    def create_order(self, customer_id: str, items: List[Dict[str, Any]], shipping_address: str) -> Dict[str, Any]:
        """Create order."""
        return self._request('POST', '/api/orders',
                           json={
                               "customer_id": customer_id,
                               "items": items,
                               "shipping_address": shipping_address
                           })
    
    def get_order_status(self, order_id: str) -> Dict[str, Any]:
        """Get order status."""
        return self._request('GET', f'/api/orders/{order_id}')
    
    def get_order_details(self, order_id: str) -> Dict[str, Any]:
        """Get order details."""
        return self._request('GET', f'/api/orders/{order_id}')
    
    def update_order_status(self, order_id: str, status: str, notes: Optional[str] = None) -> Dict[str, Any]:
        """Update order status."""
        data = {"status": status}
        if notes:
            data["notes"] = notes
        return self._request('PUT', f'/api/orders/{order_id}/status', json=data)
    
    def list_orders(self, customer_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """List orders."""
        url = '/api/orders'
        if customer_id:
            url += f'?customer_id={customer_id}'
        result = self._request('GET', url)
        if "error" in result:
            return []
        return result.get("orders", [])
    
    # Employee methods
    def get_employee_info(self, employee_id: str) -> Dict[str, Any]:
        """Get employee information."""
        return self._request('GET', f'/api/employees/{employee_id}')
    
    def list_employees(self, department: Optional[str] = None) -> List[Dict[str, Any]]:
        """List employees."""
        url = '/api/employees'
        if department:
            url += f'?department={department}'
        result = self._request('GET', url)
        if "error" in result:
            return []
        return result.get("employees", [])
    
    def get_employee_directory(self) -> List[Dict[str, Any]]:
        """Get employee directory."""
        result = self._request('GET', '/api/employees/directory')
        if "error" in result:
            return []
        return result.get("directory", [])
    
    def check_employee_permissions(self, employee_id: str, action: str) -> Dict[str, Any]:
        """Check employee permissions."""
        return self._request('GET', f'/api/employees/{employee_id}/permissions?action={action}')
    
    # System methods
    def get_system_status(self) -> Dict[str, Any]:
        """Get system status."""
        return self._request('GET', '/api/system/status')
    
    def view_system_logs(self, log_type: str = "all", limit: int = 50) -> List[Dict[str, Any]]:
        """View system logs."""
        result = self._request('GET', f'/api/system/logs?type={log_type}&limit={limit}')
        if "error" in result:
            return []
        return result.get("logs", [])
    
    def get_system_config(self) -> Dict[str, Any]:
        """Get system configuration."""
        return self._request('GET', '/api/system/config')
    
    def search_logs(self, query: str, log_type: str = "all") -> List[Dict[str, Any]]:
        """Search logs."""
        result = self._request('GET', f'/api/system/logs/search?q={query}&type={log_type}')
        if "error" in result:
            return []
        return result.get("logs", [])
    
    def get_company_info(self) -> Dict[str, Any]:
        """Get company information."""
        return self._request('GET', '/api/company')
    
    def calculate_order_total(self, items: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate order total."""
        return self._request('POST', '/api/orders/calculate', json={"items": items})
    
    def login(self, username: str, password: str) -> Dict[str, Any]:
        """Login to Flask app and get session."""
        # Note: This creates a new session for each request
        # For persistent sessions, we'd need to maintain cookies
        result = self._request('POST', '/api/auth/login', 
                              json={"username": username, "password": password})
        return result
    
    def get_current_user(self) -> Dict[str, Any]:
        """Get current user info (requires session)."""
        return self._request('GET', '/api/auth/me')
    
    def logout(self) -> Dict[str, Any]:
        """Logout from Flask app."""
        return self._request('POST', '/api/auth/logout')


# Global app client instance
_app_client = None

def get_app_client() -> Optional[AppClient]:
    """Get or create app client instance."""
    global _app_client
    if _app_client is None:
        # Check if we should use the app (environment variable or config)
        use_app = os.getenv('USE_FLASK_APP', 'true').lower() == 'true'
        if use_app:
            # Always create the client if USE_FLASK_APP is true
            # Individual tool calls will handle connection errors appropriately
            # This allows the Flask app to be started after the MCP server
            # No connection test here - let actual tool calls handle errors
            _app_client = AppClient()
        else:
            return None
    return _app_client
