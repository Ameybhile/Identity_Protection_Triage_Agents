# Lessons

Short rules learned from past mistakes. Every line here is added to the model's instructions,
so keep each one specific and testable. When the agent gets a case wrong, write the lesson
here, add the case to data/cases.json, and re-run the evals.

- A sign-in through the corporate VPN looks like travel. Check the named location before treating a foreign country as suspicious.
- A password that an attacker guessed is compromised even if MFA stopped the sign-in. Always propose a password reset.
- A new MFA method registered minutes after an unfamiliar sign-in is the attacker keeping access. Propose removing it and re-registering MFA.
