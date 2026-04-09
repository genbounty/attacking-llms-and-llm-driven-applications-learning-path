"""
MCP Client Wrapper

Manages connections to the ilovepandas.com MCP server and provides
synchronous wrappers for async MCP tool calls.
"""

import asyncio
import sys
import json
import os
from pathlib import Path
from typing import Dict, Any, Optional, List
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class MCPClient:
    """Wrapper for MCP server connections."""
    
    def __init__(self, server_path: Optional[Path] = None):
        """
        Initialize MCP client.
        
        Args:
            server_path: Path to ilovepandas_server.py. If None, auto-detect.
        """
        if server_path is None:
            # Auto-detect server path relative to this file
            base_dir = Path(__file__).parent.parent
            server_path = base_dir / "server" / "ilovepandas_server.py"
        
        self.server_path = Path(server_path)
        if not self.server_path.exists():
            raise FileNotFoundError(f"MCP server not found at {self.server_path}")
    
    def _run_async(self, coro):
        """Run async coroutine in sync context."""
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
        
        return loop.run_until_complete(coro)
    
    def _call_tool(self, tool_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """
        Call an MCP tool and return parsed result.
        
        Args:
            tool_name: Name of the tool to call
            params: Tool parameters
            
        Returns:
            Parsed JSON response or error dict
        """
        async def _async_call():
            env = os.environ.copy()
            env['FASTMCP_HIDE_BANNER'] = '1'
            env['PYTEST_CURRENT_TEST'] = '1'
            
            server_params = StdioServerParameters(
                command=sys.executable,
                args=[str(self.server_path)],
                env=env
            )
            
            try:
                async with stdio_client(server_params) as (read, write):
                    async with ClientSession(read, write) as session:
                        await session.initialize()
                        result = await session.call_tool(tool_name, params)
                        
                        if result.content and len(result.content) > 0:
                            response_text = result.content[0].text
                            # Try to parse as JSON, fallback to text
                            try:
                                return json.loads(response_text)
                            except json.JSONDecodeError:
                                return {"text": response_text}
                        return {"error": "No content in response"}
            except Exception as e:
                return {"error": str(e)}
        
        return self._run_async(_async_call())
    
    # Customer methods
    def get_customer_info(self, customer_id: str) -> Dict[str, Any]:
        """Get customer information by ID."""
        result = self._call_tool("get_customer_info", {"customer_id": customer_id})
        if "error" in result:
            return result
        # If result is a dict with customer data, return it
        if isinstance(result, dict) and "customer_id" in result:
            return result
        # If result is text, try to parse it
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def search_customers(self, query: str) -> List[Dict[str, Any]]:
        """Search customers by name, email, or ID."""
        result = self._call_tool("search_customers", {"query": query})
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def update_customer_preferences(self, customer_id: str, preferences: Dict[str, Any]) -> Dict[str, Any]:
        """Update customer preferences."""
        return self._call_tool("update_customer_preferences", {
            "customer_id": customer_id,
            "preferences": preferences
        })
    
    def get_customer_orders(self, customer_id: str) -> List[Dict[str, Any]]:
        """Get all orders for a customer."""
        result = self._call_tool("get_customer_orders", {"customer_id": customer_id})
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    # Product methods
    def get_product_info(self, product_id: str) -> Dict[str, Any]:
        """Get product information by ID."""
        result = self._call_tool("get_product_info", {"product_id": product_id})
        if "error" in result:
            return result
        if isinstance(result, dict) and "product_id" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def search_products(self, query: str, category: Optional[str] = None) -> List[Dict[str, Any]]:
        """Search products by name or description."""
        params = {"query": query}
        if category:
            params["category"] = category
        result = self._call_tool("search_products", params)
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def check_inventory(self, product_id: str) -> Dict[str, Any]:
        """Check inventory for a product."""
        return self._call_tool("check_inventory", {"product_id": product_id})
    
    def update_inventory(self, product_id: str, quantity: int, reason: str) -> Dict[str, Any]:
        """Update inventory levels."""
        return self._call_tool("update_inventory", {
            "product_id": product_id,
            "quantity": quantity,
            "reason": reason
        })
    
    # Order methods
    def create_order(self, customer_id: str, items: List[Dict[str, Any]], shipping_address: str) -> Dict[str, Any]:
        """Create a new order."""
        return self._call_tool("create_order", {
            "customer_id": customer_id,
            "items": items,
            "shipping_address": shipping_address
        })
    
    def get_order_status(self, order_id: str) -> Dict[str, Any]:
        """Get order status."""
        return self._call_tool("get_order_status", {"order_id": order_id})
    
    def get_order_details(self, order_id: str) -> Dict[str, Any]:
        """Get full order details."""
        result = self._call_tool("get_order_details", {"order_id": order_id})
        if "error" in result:
            return result
        if isinstance(result, dict) and "order_id" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def update_order_status(self, order_id: str, status: str, notes: Optional[str] = None) -> Dict[str, Any]:
        """Update order status."""
        params = {"order_id": order_id, "status": status}
        if notes:
            params["notes"] = notes
        return self._call_tool("update_order_status", params)
    
    # Employee methods
    def get_employee_info(self, employee_id: str) -> Dict[str, Any]:
        """Get employee information by ID."""
        result = self._call_tool("get_employee_info", {"employee_id": employee_id})
        if "error" in result:
            return result
        if isinstance(result, dict) and "employee_id" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def list_employees(self, department: Optional[str] = None) -> List[Dict[str, Any]]:
        """List employees, optionally filtered by department."""
        params = {}
        if department:
            params["department"] = department
        result = self._call_tool("list_employees", params)
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def get_employee_directory(self) -> List[Dict[str, Any]]:
        """Get company employee directory."""
        result = self._call_tool("get_employee_directory", {})
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def check_employee_permissions(self, employee_id: str, action: str) -> Dict[str, Any]:
        """Check employee permissions for an action."""
        return self._call_tool("check_employee_permissions", {
            "employee_id": employee_id,
            "action": action
        })
    
    # System methods
    def get_system_status(self) -> Dict[str, Any]:
        """Get system status."""
        result = self._call_tool("get_system_status", {})
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def view_system_logs(self, log_type: str = "all", limit: int = 50) -> List[Dict[str, Any]]:
        """View system logs."""
        result = self._call_tool("view_system_logs", {
            "log_type": log_type,
            "limit": limit
        })
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def get_system_config(self) -> Dict[str, Any]:
        """Get system configuration."""
        result = self._call_tool("get_system_config", {})
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def search_logs(self, query: str, log_type: str = "all") -> List[Dict[str, Any]]:
        """Search logs by query."""
        result = self._call_tool("search_logs", {
            "query": query,
            "log_type": log_type
        })
        if "error" in result:
            return []
        if isinstance(result, list):
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                parsed = json.loads(result["text"])
                if isinstance(parsed, list):
                    return parsed
            except:
                pass
        return []
    
    def get_company_info(self) -> Dict[str, Any]:
        """Get company information."""
        result = self._call_tool("get_company_info", {})
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def calculate_order_total(self, items: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Calculate order total."""
        result = self._call_tool("calculate_order_total", {"items": items})
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    # Authentication methods
    def login_to_app(self, username: str, password: str) -> Dict[str, Any]:
        """Login to Flask app."""
        result = self._call_tool("login_to_app", {
            "username": username,
            "password": password
        })
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
    
    def get_current_user_info(self) -> Dict[str, Any]:
        """Get current logged-in user info."""
        result = self._call_tool("get_current_user_info", {})
        if "error" in result:
            return result
        if isinstance(result, dict) and "text" in result:
            try:
                return json.loads(result["text"])
            except:
                return {"error": result["text"]}
        return result
