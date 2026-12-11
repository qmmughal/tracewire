"""Bedrock + LangChain retrieval helper."""

import boto3
from langchain_anthropic import ChatAnthropic
from langchain_core.prompts import ChatPromptTemplate

bedrock = boto3.client("bedrock-runtime", region_name="us-east-1")

MODEL_ID = "anthropic.claude-3-5-sonnet-20240620-v1:0"

prompt = ChatPromptTemplate.from_messages(
    [("system", "You answer questions about our product docs."), ("human", "{question}")]
)

llm = ChatAnthropic(model="claude-3-5-haiku-latest")


def invoke(body: str) -> bytes:
    response = bedrock.invoke_model(modelId=MODEL_ID, body=body)
    return response["body"].read()
