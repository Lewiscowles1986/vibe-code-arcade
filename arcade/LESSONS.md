# Arcade lessons

Lessons the AI has learned that help with any game. Short entries, newest at
the bottom.

- Decorative overlays (confetti, banners) should not block clicks or keys.
- Keep each player's score and controls separate from shared game state.
- Test what happens when you lose, not just when you win.
- Clear held keys, touch buttons, and controller state on `window` `blur` and `document` `visibilitychange` (and ignore `e.repeat` on menu/jump toggles), so switching windows or opening DevTools never leaves a key stuck down.
