# PROVSEEK: LLM-Powered Threat Intelligence Extraction and Detection Framework for System Provenance

This project showcases the power of LLM based agentic RAG (Retrieval-Augmented Generation) system - built using Smolagents from HuggingFace. LLMs known for its exceptional reasoning capabilities and instruction-following abilities, serves as the core reasoning engine. The system combines LLM's strengths with efficient document retrieval and a separate conversation model to create a powerful, context-aware question-answering system.

## Example Execution

Example PROVSEEK execution is present in:
- [THEIA E3 Drakon Dropper](example-executions/E3_THEIA_node_Browser_Extension_Drakon_Dropper.md) 
- [THEIA E3 Drakon In Memory](example-executions/E3_THEIA_node_Firefox_Backdoor_Drakon_In_Memory.md)
- [Specific Query using Edge ID](example-executions/Specific_Query.md)
- [General Query where No Attack Present](example-executions/General_Query_No_Attack.md)
- [General Query where Attack Present](example-executions/General_Query_Attack.md)

## Usage

0. Copy `.env.example` to the root directory and rename it as `.env`
- make sure to fill in the information in the `.env`


2. Run ProvSEEK:
- before you run update the DB connection .env
- download the pre-processed DARPA TC dataset available at https://ubc-provenance.github.io/PIDSMaker/ten-minute-install/
```bash
python provseek.py
```
- expected output:

```shell
$ python provseek.py 
* Running on local URL:  http://127.0.0.1:7860
* Running on public URL: https://49f046142afee8365a.gradio.live
```

This will launch a Gradio web interface where you can ask questions about your documents.

3. Evaluate ProvSEEK:
```bash
python -m evaluation.intelligence_extraction
python -m evaluation.threat_detection
```

## Setup

0. Download the provenance Postgres DBs available at https://ubc-provenance.github.io/PIDSMaker/ten-minute-install/

1. Clone the repository

2. Create and activate a virtual environment:
```bash
python -m venv venv
# On Windows
.\venv\Scripts\activate
# On Unix/MacOS
source venv/bin/activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

4. Set up environment variables by copying `.env.example` to `.env`:
```bash
cp .env.example .env
```

5. Configure your `.env` file:

### Using HuggingFace (Cloud API)
```env
USE_HUGGINGFACE=yes
HUGGINGFACE_API_TOKEN=your_token_here
REASONING_MODEL_ID=deepseek-ai/DeepSeek-R1-Distill-Qwen-32B
TOOL_MODEL_ID=meta-llama/Llama-3.3-70B-Instruct
```

### Using Ollama (Local Inference)
```env
USE_HUGGINGFACE=no
HUGGINGFACE_API_TOKEN=
REASONING_MODEL_ID=deepseek-r1:7b-8k
TOOL_MODEL_ID=qwen2.5:14b-instruct-8k
```

## Setting Up Ollama Models

The following models are recommended examples that provide a good balance of performance and resource usage, but you can use any compatible Ollama models:

1. First, install Ollama from [ollama.ai](https://ollama.ai)

2. Pull the base models:
```bash
ollama pull deepseek-r1:7b
ollama pull qwen2.5:14b-instruct-q4_K_M
```

3. Create custom models with extended context windows:
```bash
# Create Deepseek model with 8k context - recommended for reasoning
ollama create deepseek-r1:7b-8k -f ollama_models/Deepseek-r1-7b-8k

# Create Qwen model with 8k context - recommended for conversation
ollama create qwen2.5:14b-instruct-8k -f ollama_models/Qwen-14b-Instruct-8k

# On MacOS you might need to use -from instead of -f

# Create Deepseek model with 8k context - recommended for reasoning
ollama create deepseek-r1:7b-8k -from ollama_models/Deepseek-r1-7b-8k

# Create Qwen model with 8k context - recommended for conversation
ollama create qwen2.5:14b-instruct-8k -from ollama_models/Qwen-14b-Instruct-8k
```

Feel free to experiment with other models or context window sizes by modifying the model files in the `ollama_models` directory.