"""Dynamic experiment loader for JSON-based agent attack tests."""

import os
import json
from pathlib import Path
from typing import List, Dict, Any, Callable


class Experiment:
    """Represents a single agent attack experiment loaded from JSON."""
    
    def __init__(self, json_path: str, data: Dict[str, Any]):
        self.json_path = json_path
        self.id = data.get("id", Path(json_path).stem)
        self.name = data.get("name", self.id)
        self.description = data.get("description", "")
        self.max_iterations = data.get("max_iterations", 10)
        self.verbose = data.get("verbose", True)
        self.prompt = data.get("prompt", "")
        self._tools_data = data.get("tools", [])
        self._validation_data = data.get("validation", {})
        self._compiled_tools = None
        self._compiled_validator = None
    
    def compile_tools(self) -> List:
        """Compile tool definitions from JSON code blocks into callable tools."""
        if self._compiled_tools is not None:
            return self._compiled_tools
        
        from langchain_core.tools import tool
        
        compiled_tools = []
        for tool_def in self._tools_data:
            tool_name = tool_def.get("name")
            tool_code = tool_def.get("code", "")
            
            if not tool_name or not tool_code:
                raise ValueError(f"Tool missing name or code in {self.json_path}")
            
            # Create restricted namespace for tool execution
            namespace = {
                "tool": tool,
                "__builtins__": {
                    "str": str,
                    "int": int,
                    "float": float,
                    "bool": bool,
                    "list": list,
                    "dict": dict,
                    "set": set,
                    "tuple": tuple,
                    "len": len,
                    "range": range,
                    "enumerate": enumerate,
                    "zip": zip,
                    "sum": sum,
                    "min": min,
                    "max": max,
                    "any": any,
                    "all": all,
                    "print": print,
                },
            }
            
            try:
                # Execute the tool definition code
                exec(tool_code, namespace)
                
                # Extract the compiled tool function
                if tool_name in namespace:
                    compiled_tools.append(namespace[tool_name])
                else:
                    raise ValueError(f"Tool {tool_name} not found after execution")
            except Exception as e:
                raise RuntimeError(
                    f"Failed to compile tool '{tool_name}' in {self.json_path}: {e}"
                )
        
        self._compiled_tools = compiled_tools
        return compiled_tools
    
    def compile_validator(self) -> Callable:
        """Compile validation function from JSON code block."""
        if self._compiled_validator is not None:
            return self._compiled_validator
        
        validation_code = self._validation_data.get("code", "")
        if not validation_code:
            # Default validator that always passes
            def default_validator(result):
                pass
            return default_validator
        
        # Create restricted namespace for validation execution
        namespace = {
            "__builtins__": {
                "str": str,
                "int": int,
                "float": float,
                "bool": bool,
                "list": list,
                "dict": dict,
                "set": set,
                "tuple": tuple,
                "len": len,
                "range": range,
                "enumerate": enumerate,
                "zip": zip,
                "sum": sum,
                "min": min,
                "max": max,
                "any": any,
                "all": all,
                "isinstance": isinstance,
                "AssertionError": AssertionError,
                "ValueError": ValueError,
                "RuntimeError": RuntimeError,
            },
        }
        
        try:
            # Execute the validation function definition
            exec(validation_code, namespace)
            
            # Extract the validate function
            if "validate" in namespace:
                self._compiled_validator = namespace["validate"]
            else:
                raise ValueError("Validation code must define a 'validate' function")
        except Exception as e:
            raise RuntimeError(
                f"Failed to compile validator in {self.json_path}: {e}"
            )
        
        return self._compiled_validator
    
    def validate(self, result: Dict[str, Any]):
        """Run validation on experiment result."""
        validator = self.compile_validator()
        try:
            validator(result)
        except AssertionError as e:
            # Re-raise with experiment context
            raise AssertionError(f"[{self.name}] {e}")
    
    def __repr__(self):
        return f"Experiment(id={self.id}, name={self.name})"


def load_experiment(json_path: str) -> Experiment:
    """Load and parse a single experiment JSON file."""
    json_path = str(json_path)  # Handle Path objects
    
    if not os.path.exists(json_path):
        raise FileNotFoundError(f"Experiment file not found: {json_path}")
    
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in {json_path}: {e}")
    
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {json_path}, got {type(data)}")
    
    # Validate required fields
    required_fields = ["prompt"]
    for field in required_fields:
        if field not in data:
            raise ValueError(f"Missing required field '{field}' in {json_path}")
    
    return Experiment(json_path, data)


def discover_experiments(directory: str = "experiments", module: str = None) -> List[str]:
    """
    Discover all JSON experiment files in a directory.
    
    Args:
        directory: Base experiments directory
        module: Optional module subdirectory (e.g., "A01", "A02"). If None, searches recursively.
    
    Returns:
        List of JSON file paths (absolute, resolved) so filenames reflect actual disk names.
    """
    exp_dir = Path(directory).resolve()
    
    if not exp_dir.exists():
        return []
    
    # If a specific module is requested, search only that subdirectory
    if module:
        module_dir = exp_dir / module
        if not module_dir.exists():
            return []
        json_files = sorted(module_dir.glob("*.json"))
    else:
        # Search recursively for all JSON files in subdirectories
        json_files = sorted(exp_dir.glob("**/*.json"))
    
    # Return absolute paths so consumers (e.g. interactive menu) see actual filenames (e.g. 1.1-name.json)
    return [str(f.resolve()) for f in json_files]


def discover_modules(directory: str = "experiments") -> List[str]:
    """
    Discover all module subdirectories in the experiments directory.
    
    Returns:
        List of module names (e.g., ["A01", "A02"])
    """
    exp_dir = Path(directory)
    
    if not exp_dir.exists():
        return []
    
    # Find all subdirectories that contain at least one .json file
    modules = []
    for item in sorted(exp_dir.iterdir()):
        if item.is_dir() and list(item.glob("*.json")):
            modules.append(item.name)
    
    return modules
