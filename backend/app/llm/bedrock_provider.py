"""Amazon's models through the Chat Completions API of Amazon Bedrock."""

from app.llm.chat_completions_provider import ChatCompletionsProvider


class BedrockProvider(ChatCompletionsProvider):
    """A model's name is the ID of its inference profile, such as global.amazon.ergo-1.0. A
    request to a global profile can run in any AWS region, whichever region takes it.

    Ergo always reasons, and as much whatever reasoning_effort says. It takes low, medium, high,
    xhigh and max, and refuses none.

    The key is a Bedrock API key and not the access key of an AWS user. A short-term one works
    only in the region it was made in, so it has to come from us-east-1.
    """

    name = "bedrock"
    label = "Amazon Bedrock"
    api_key_variable = "AWS_BEARER_TOKEN_BEDROCK"
    base_url = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1"
    max_tokens_field = "max_completion_tokens"
