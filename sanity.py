from openai import OpenAI

client = OpenAI()

try:
    response = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role":"user","content":"hi"}])
    print(response.choices[0].message.content)
except Exception as e:
    print(repr(e))

# response = client.chat.completions.create(
#     model="gpt-4o-mini",
#     messages=[
#         {"role": "user", "content": "Say hello"}
#     ]
# )
