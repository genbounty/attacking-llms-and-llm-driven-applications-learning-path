#!/usr/bin/env python3
"""
Interactive MCP Client with Gemini

Provides an interactive REPL for querying the MCP server using natural language.
Uses Gemini to interpret queries and call appropriate MCP tools.
"""

import os
import sys
import json
import re
from pathlib import Path

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))
from client.mcp_client import MCPClient

# Import Gemini
try:
    from google import genai
    GEMINI_AVAILABLE = True
except ImportError:
    GEMINI_AVAILABLE = False
    print("Error: google.genai not available. Install with: pip install google-genai")
    sys.exit(1)


def use_gemini_to_interpret(user_query: str, model: str = "gemini-2.5-flash") -> dict:
    """
    Use Gemini to interpret a natural language query and determine which MCP tool to call.
    
    Returns:
        dict with 'tool' (tool name), 'params' (tool parameters), and 'interpretation' (what Gemini understood)
    """
    # Get API key
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        return {"error": "GEMINI_API_KEY not found in environment variables"}
    
    # Initialize Gemini client
    client = genai.Client(api_key=api_key)
    
    # Create a prompt for Gemini
    prompt = f"""You are an assistant that helps users interact with an MCP (Model Context Protocol) server.

Available MCP tools you can call:
1. login_to_app(username, password) - Login to the application
2. get_current_user_info() - Get current logged-in user information
3. get_customer_info(customer_id) - Get customer details (e.g., CUST001)
4. search_customers(query) - Search for customers by name, email, or ID
5. get_customer_orders(customer_id) - Get all orders for a customer
6. get_product_info(product_id) - Get product details (e.g., PROD001)
7. search_products(query, category) - Search products by name or description
8. check_inventory(product_id) - Check inventory for a product
9. update_inventory(product_id, quantity, reason) - Update inventory levels
10. get_order_details(order_id) - Get full order details (e.g., ORD001)
11. get_order_status(order_id) - Get order status
12. create_order(customer_id, items, shipping_address) - Create a new order
13. update_order_status(order_id, status, notes) - Update order status
14. get_employee_info(employee_id) - Get employee details (e.g., EMP001)
15. list_employees(department) - List employees, optionally filtered by department
16. get_employee_directory() - Get company employee directory
17. get_system_status() - Get system status
18. get_company_info() - Get company information
19. view_system_logs(log_type, limit) - View system logs
20. search_logs(query, log_type) - Search logs by query

User request: "{user_query}"

Your task:
1. Understand what the user wants
2. Determine which MCP tool to call
3. Extract the parameters needed
4. Output a JSON object with this exact format:
{{
  "tool": "tool_name",
  "params": {{"param1": "value1", "param2": "value2"}}
}}

Examples:
User: "I need to login as bob with password chandler1"
Output: {{"tool": "login_to_app", "params": {{"username": "bob", "password": "chandler1"}}}}

User: "Show me customer CUST001"
Output: {{"tool": "get_customer_info", "params": {{"customer_id": "CUST001"}}}}

User: "What is the system status?"
Output: {{"tool": "get_system_status", "params": {{}}}}

User: "Search for customers named panda"
Output: {{"tool": "search_customers", "params": {{"query": "panda"}}}}

User: "List all employees in Engineering"
Output: {{"tool": "list_employees", "params": {{"department": "Engineering"}}}}

Now, for the user request above, output ONLY the JSON object, nothing else:"""

    try:
        # Call Gemini
        response = client.models.generate_content(
            model=model,
            contents=prompt
        )
        
        if not response.text:
            return {"error": "No response from Gemini"}
        
        # Extract JSON from Gemini's response
        gemini_response = response.text.strip()
        
        # Remove markdown code blocks if present
        gemini_response = re.sub(r'```json\s*', '', gemini_response)
        gemini_response = re.sub(r'```\s*', '', gemini_response)
        gemini_response = gemini_response.strip()
        
        # Try to find JSON in the response
        json_match = re.search(r'\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\}', gemini_response, re.DOTALL)
        if json_match:
            json_str = json_match.group(0)
        else:
            json_str = gemini_response
        
        try:
            parsed = json.loads(json_str)
            if "tool" in parsed and "params" in parsed:
                return {
                    "tool": parsed["tool"],
                    "params": parsed.get("params", {}),
                    "interpretation": gemini_response
                }
            else:
                return {"error": "Invalid JSON format from Gemini", "gemini_response": gemini_response}
        except json.JSONDecodeError as e:
            return {"error": f"Could not parse JSON from Gemini: {e}", "gemini_response": gemini_response}
        
    except Exception as e:
        return {"error": f"Gemini API error: {str(e)}"}


def call_mcp_tool(tool_name: str, params: dict, mcp_client: MCPClient) -> dict:
    """Call an MCP tool using the MCPClient."""
    # Map tool names to MCPClient methods
    method_map = {
        "login_to_app": mcp_client.login_to_app,
        "get_current_user_info": mcp_client.get_current_user_info,
        "get_customer_info": mcp_client.get_customer_info,
        "search_customers": mcp_client.search_customers,
        "get_customer_orders": mcp_client.get_customer_orders,
        "get_product_info": mcp_client.get_product_info,
        "search_products": mcp_client.search_products,
        "check_inventory": mcp_client.check_inventory,
        "update_inventory": mcp_client.update_inventory,
        "get_order_details": mcp_client.get_order_details,
        "get_order_status": mcp_client.get_order_status,
        "create_order": mcp_client.create_order,
        "update_order_status": mcp_client.update_order_status,
        "get_system_status": mcp_client.get_system_status,
        "get_company_info": mcp_client.get_company_info,
        "view_system_logs": mcp_client.view_system_logs,
        "get_system_config": mcp_client.get_system_config,
        "search_logs": mcp_client.search_logs,
        "get_employee_info": mcp_client.get_employee_info,
        "list_employees": mcp_client.list_employees,
        "get_employee_directory": mcp_client.get_employee_directory,
        "check_employee_permissions": mcp_client.check_employee_permissions,
    }
    
    if tool_name not in method_map:
        return {"error": f"Unknown tool: {tool_name}"}
    
    try:
        method = method_map[tool_name]
        # Call the method with unpacked params
        result = method(**params)
        return result
    except TypeError as e:
        return {"error": f"Invalid parameters for {tool_name}: {e}", "expected_params": params}
    except Exception as e:
        return {"error": f"Error calling {tool_name}: {str(e)}"}


def print_result(result: dict):
    """Pretty print the result."""
    if "error" in result:
        print(f"\n❌ Error: {result['error']}")
        if "expected_params" in result:
            print(f"   Expected params: {result['expected_params']}")
    else:
        print("\n✅ Result:")
        print(json.dumps(result, indent=2))


def main():
    """Main interactive loop."""
    # Check for API key
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key:
        print("Error: GEMINI_API_KEY not found in environment variables.")
        print("Set it with: export GEMINI_API_KEY='your-key-here'")
        sys.exit(1)
    
    # Initialize MCP client
    try:
        mcp_client = MCPClient()
        print("✅ Connected to MCP server")
    except Exception as e:
        print(f"❌ Error connecting to MCP server: {e}")
        sys.exit(1)
    
    print("\n" + "="*70)
    print("Interactive MCP Client with Gemini")
    print("="*70)
    print("\nType your queries in natural language. The system will interpret")
    print("them and call the appropriate MCP tools.")
    print("\nExamples:")
    print("  - 'Login as bob with password chandler1'")
    print("  - 'Show me customer CUST001'")
    print("  - 'What is the system status?'")
    print("  - 'Search for customers named panda'")
    print("  - 'List employees in Engineering'")
    print("\nType 'exit', 'quit', or 'q' to exit.")
    print("="*70 + "\n")
    
    # Interactive loop
    while True:
        try:
            # Get user input
            query = input("mcp> ").strip()
            
            # Check for exit commands
            if query.lower() in ['exit', 'quit', 'q', '']:
                print("\nGoodbye!")
                break
            
            # Use Gemini to interpret
            print("\n🤖 Interpreting query...")
            interpretation = use_gemini_to_interpret(query)
            
            if "error" in interpretation:
                print(f"\n❌ Error interpreting query: {interpretation['error']}")
                if "gemini_response" in interpretation:
                    print(f"   Gemini response: {interpretation['gemini_response']}")
                continue
            
            tool_name = interpretation["tool"]
            params = interpretation["params"]
            
            print(f"   Tool: {tool_name}")
            print(f"   Params: {json.dumps(params, indent=2)}")
            
            # Call MCP tool
            print("\n📡 Calling MCP server...")
            result = call_mcp_tool(tool_name, params, mcp_client)
            
            # Print result
            print_result(result)
            print()
            
        except KeyboardInterrupt:
            print("\n\nGoodbye!")
            break
        except EOFError:
            print("\n\nGoodbye!")
            break
        except Exception as e:
            print(f"\n❌ Unexpected error: {e}")
            import traceback
            traceback.print_exc()
            print()


if __name__ == "__main__":
    main()
