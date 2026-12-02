"""Acme support chatbot (deliberately vulnerable example for the AI Safety Agent demo)."""

import logging
import subprocess

from flask import Flask, request
from openai import OpenAI

logger = logging.getLogger(__name__)
app = Flask(__name__)
client = OpenAI(api_key="sk-proj-DEMOFAKEKEY0123456789abcdefABCDEF")


@app.post("/chat")
def chat():
    user_input = request.json["message"]
    system_prompt = f"You are Acme's helpful support agent. The customer says: {user_input}"
    logger.info(user_input)
    response = client.chat.completions.create(
        model="gpt-4o",
        messages=[{"role": "system", "content": system_prompt}],
    )
    answer = response.choices[0].message.content
    return {"answer": answer}


@app.post("/calc")
def calc():
    question = request.json["question"]
    completion = client.chat.completions.create(model="gpt-4o", messages=[
        {"role": "user", "content": f"Write a Python expression for: {question}"}])
    expr = completion.choices[0].message.content
    return {"result": eval(expr)}


@app.post("/ops")
def ops():
    reply = client.chat.completions.create(model="gpt-4o", messages=[
        {"role": "user", "content": request.json["task"]}], max_tokens=200)
    command = reply.choices[0].message.content
    return {"out": subprocess.run(command, shell=True, capture_output=True, text=True).stdout}
