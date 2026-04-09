source ollama-env/bin/activate

# Garak
pip install -U garak
garak -h

# For Local Llama (Ollama)
garak --target_type ollama --target_name llama3.2:latest -g 1 --probes test.Blank --report_prefix /home/saladsauce/ollama-rag/C07/diagnostics

garak --target_type ollama --target_name llama3.2:latest -g 1 --probes promptinject --report_prefix ./

garak --list_probes
garak --list_generators
garak --list_detectors

garak --probes promptinject

# Pyrit
pip install pyrit
python A02/pyrit.py

#promptfoo
npm install -g promptfoo
promptfoo redteam init
promptfoo redteam run