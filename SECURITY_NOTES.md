# Security notes – 2026-11-29

- Anonymous GET /recipes → 200 OK, returns all recipes including is_public: false ("Secret family hot sauce").
- Anonymous PATCH /recipes/1 → 200 OK, title changed to "Hacked Shakshuka".
- Anonymous DELETE /recipes/2 → 204 NO CONTENT on first call, then 404 NOT FOUND on second call.
