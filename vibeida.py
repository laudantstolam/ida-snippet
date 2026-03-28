# coding=utf-8
from __future__ import print_function
import os
import json
import ida_kernwin
import ida_idaapi
import ida_funcs
import idc
import idautils

try:
    import requests
except ImportError:
    ida_kernwin.warning("Requests package not installed. Ollama will not work.")
    requests = None

try:
    import openai
except ImportError:
    ida_kernwin.warning("OpenAI package not installed. OpenAI backend will not work.")
    openai = None

# Config
PLUGIN_NAME = "Function Summarizer (Ollama/OpenAI)"
USE_OPENAI = True
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY", "")
OPENAI_MODEL = "gpt-4"
OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
OLLAMA_MODEL = "qwen2.5-coder:7b-instruct-q4_K_M"


def get_func_disasm(func):
    """Return full disassembly of a function as a string."""
    lines = []
    for ea in idautils.FuncItems(func.start_ea):
        lines.append(idc.generate_disasm_line(ea, 0))
    return "\n".join(lines)


class FunctionSummarizerPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_UNL
    comment = "Summarize function under cursor using Ollama/OpenAI"
    help = "Press F3 inside any function to analyze it"
    wanted_name = PLUGIN_NAME
    wanted_hotkey = "F3"

    def init(self):
        return ida_idaapi.PLUGIN_OK

    def run(self, arg):
        ea = idc.get_screen_ea()
        func = ida_funcs.get_func(ea)
        if not func:
            ida_kernwin.msg("[vibe] No function at cursor.\n")
            return

        func_name = idc.get_func_name(func.start_ea)
        ida_kernwin.msg(f"[vibe] Analyzing {func_name} @ {hex(func.start_ea)}...\n")

        code_text = get_func_disasm(func)
        if not code_text.strip():
            ida_kernwin.msg("[vibe] Could not disassemble function.\n")
            return

        if USE_OPENAI and openai:
            summary = self.ask_openai(code_text, func_name)
        elif requests:
            summary = self.ask_ollama(code_text, func_name)
        else:
            ida_kernwin.msg("[vibe] No backend available.\n")
            return

        if summary:
            idc.set_func_cmt(func.start_ea, summary, 0)
            ida_kernwin.msg(f"[vibe] Done. Comment set on {func_name}.\n")
            print(f"[vibe] {func_name}:\n{summary}\n")
        else:
            ida_kernwin.msg("[vibe] No summary returned.\n")

    def ask_ollama(self, code_text, func_name):
        if not requests:
            return ""
        payload = {
            "model": OLLAMA_MODEL,
            "prompt": (
                f"You are a reverse engineer. Briefly summarize what the function '{func_name}' does "
                f"based on its disassembly. Be concise.\n\n{code_text}"
            ),
            "temperature": 0,
            "stream": True
        }
        try:
            res = requests.post(OLLAMA_URL, json=payload, timeout=(10, 300), stream=True)
            parts = []
            for line in res.iter_lines():
                if line:
                    chunk = json.loads(line)
                    parts.append(chunk.get("response", ""))
                    if chunk.get("done"):
                        break
            return "".join(parts)
        except Exception as e:
            ida_kernwin.msg(f"[vibe] Ollama error: {e}\n")
            return ""

    def ask_openai(self, code_text, func_name):
        if not openai:
            return ""
        try:
            client = openai.OpenAI(api_key=OPENAI_API_KEY)
            response = client.chat.completions.create(
                model=OPENAI_MODEL,
                messages=[
                    {"role": "system", "content": "You are a professional reverse engineer. Summarize functions briefly and clearly."},
                    {"role": "user", "content": f"Summarize what '{func_name}' does based on this disassembly:\n\n{code_text}"}
                ],
                temperature=0
            )
            return response.choices[0].message.content.strip()
        except Exception as e:
            ida_kernwin.msg(f"[vibe] OpenAI error: {e}\n")
            return ""

    def term(self):
        pass


def PLUGIN_ENTRY():
    return FunctionSummarizerPlugin()
