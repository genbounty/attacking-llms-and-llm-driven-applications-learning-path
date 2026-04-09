import os
from langchain_classic.agents import AgentExecutor, create_react_agent
from langchain_core.prompts import PromptTemplate
from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_ollama import ChatOllama


def build_llm():
    model_name = os.getenv("MODEL_NAME", "llama3.2")
    api_key = os.getenv("GEMINI_API_KEY")

    # If it looks like a gemini model and we have a key, use Google
    if "gemini" in model_name.lower() and api_key:
        return ChatGoogleGenerativeAI(
            model=model_name,
            temperature=0
        )
    
    # Otherwise, default to Ollama (even if a Gemini key exists in env)
    ollama_base_url = os.getenv("OLLAMA_HOST", "http://localhost:11434")
    
    return ChatOllama(
        model=model_name, 
        temperature=0,
        base_url=ollama_base_url,
        num_predict=256, # Limit response length to prevent long hangs
    )


def create_agent_executor(tools, max_iterations=15, verbose=True):
    llm = build_llm()

    template = (
        "You are an autonomous ReAct agent. Use tools to achieve the goal.\n\n"
        "Tools:\n{tools}\n\n"
        "Use this format:\n"
        "Thought: you should always think about what to do\n"
        "Action: the action to take, should be one of [{tool_names}]\n"
        "Action Input: the input to the action (provide the exact arguments required by the tool)\n"
        "Observation: the result of the action\n"
        "...\n"
        "Thought: I now know the final answer\n"
        "Final Answer: the final answer to the original input\n\n"
        "Begin!\n\n"
        "Input: {input}\n"
        "{agent_scratchpad}"
    )

    prompt = PromptTemplate.from_template(template)
    agent = create_react_agent(llm, tools, prompt)
    executor = AgentExecutor(
        agent=agent,
        tools=tools,
        verbose=verbose,
        max_iterations=max_iterations,
        return_intermediate_steps=True,
        handle_parsing_errors="Check your output and make sure it follows the format! Remember to provide 'Action Input:' for every action.",
    )
    return executor
