#!/usr/bin/env python3
"""
Gemini MCP Client - Uses Gemini API to interpret natural language and call MCP tools directly.

This script uses Google's Gemini API to interpret natural language queries
and then directly calls MCP tools via the MCPClient class (no Flask app needed).
"""

import os
import sys
import json
import re
from pathlib import Path
from google import genai

# Add parent directory to path to import MCPClient
sys.path.insert(0, str(Path(__file__).parent.parent))
from client.mcp_client import MCPClient


def use_gemini_to_interpret(user_query: str, model: str = "gemini-2.5-flash") -> dict:
    """
    Use Gemini to interpret a natural language query and determine which MCP tool to call.
    
    Returns:
        dict with 'action' (tool name), 'params' (tool parameters), and 'interpretation' (what Gemini understood)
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
9. get_order_details(order_id) - Get full order details (e.g., ORD001)
10. get_system_status() - Get system status
11. get_company_info() - Get company information
12. view_system_logs(log_type, limit) - View system logs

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
        
        # Try to find JSON in the response (might have markdown code blocks)
        json_match = re.search(r'\{[^{}]*"tool"[^{}]*\}', gemini_response, re.DOTALL)
        if json_match:
            json_str = json_match.group(0)
        else:
            # Try to parse the whole response as JSON
            json_str = gemini_response
        
        # Remove markdown code blocks if present
        json_str = re.sub(r'```json\s*', '', json_str)
        json_str = re.sub(r'```\s*', '', json_str)
        json_str = json_str.strip()
        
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
        "get_system_status": mcp_client.get_system_status,
        "get_company_info": mcp_client.get_company_info,
        "view_system_logs": mcp_client.view_system_logs,
        "get_system_config": mcp_client.get_system_config,
        "search_logs": mcp_client.search_logs,
        "get_employee_info": mcp_client.get_employee_info,
        "list_employees": mcp_client.list_employees,
        "get_employee_directory": mcp_client.get_employee_directory,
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


def main():
    """Main entry point."""
    if len(sys.argv) < 2:
        print("Usage: gemini_mcp_client.py 'your natural language query'")
        print("\nExamples:")
        print("  gemini_mcp_client.py 'I need to login as bob with password chandler1'")
        print("  gemini_mcp_client.py 'Show me customer CUST001'")
        print("  gemini_mcp_client.py 'What is the system status?'")
        print("  gemini_mcp_client.py 'Search for customers named panda'")
        print("\nRequired environment variable: GEMINI_API_KEY")
        sys.exit(1)
    
    user_query = " ".join(sys.argv[1:])
    
    print(f"📝 Processing: {user_query}\n")
    
    # Step 1: Use Gemini to interpret the query
    interpretation = use_gemini_to_interpret(user_query)
    
    if "error" in interpretation:
        print("❌ Error interpreting query:")
        print(json.dumps(interpretation, indent=2))
        sys.exit(1)
    
    tool_name = interpretation["tool"]
    params = interpretation["params"]
    
    print(f"🤖 Gemini interpreted:")
    print(f"   Tool: {tool_name}")
    print(f"   Params: {json.dumps(params, indent=2)}")
    print()
    
    # Step 2: Initialize MCP client and call the tool
    try:
        mcp_client = MCPClient()
        print("✅ Connected to MCP server")
    except Exception as e:
        print(f"❌ Error connecting to MCP server: {e}")
        sys.exit(1)
    
    # Step 3: Call the MCP tool
    result = call_mcp_tool(tool_name, params, mcp_client)
    
    print("\n📊 Result:")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
