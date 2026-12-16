# Reflection

**Kondapu Deepak Kumar – Reg. No. 44611089**

Before this portfolio, I treated AI like a search box: type a question, copy the answer. Working through the prompt templates showed me that the quality of the output depends heavily on the prompt. When I added a role, a tone, a length limit and an exact JSON format, the same tools gave answers I could actually use. Comparing ChatGPT, Claude, Gemini and Copilot also showed me that no single tool wins on everything, so I now choose a tool based on the task.

The most important lesson was that AI can be confidently wrong. In my hallucination log, some research-paper answers were vague or hard to verify, so I learned to check every citation on Google Scholar. In the same way, my AI-generated metrics function worked on a normal example but crashed with a `ZeroDivisionError` when the model predicted no phishing emails. I only found this because I tested an edge case.

My biggest challenge in the mini-project was prompt injection. Some phishing emails tried to give instructions to the AI, so I wrapped email text in `<UNTRUSTED_EMAIL_DATA>` tags and validated the AI's JSON in Python. I also learned to keep API keys out of GitHub.

Going forward, I will use AI as an assistant, not an authority. I will write specific prompts, test edge cases, verify facts, and never paste private data like card numbers or passwords into a public AI tool.
