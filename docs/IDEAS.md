# Ideas for creativity and comfort

Each idea notes the privacy cost and what it would touch. The first group is already built.

## Built

- **Spoilers.** `||text||` hides text until tapped. Hidden text is colour-hidden, not blurred, so Lite mode cannot reveal it. Reply bars and quoted replies show a block instead of the words.
- **Text size.** Small, Default, Large and Extra large for messages and the message box. Saved with the other settings.
- **Lite mode.** Flat panels, no blur, no animation. It switches on by itself when the device asks to save data or reduce transparency, or has 2 GB of memory or less, and an explicit choice always wins. It never touches the screenshot overlay or sensitive-content blur.
- **Ctrl or Cmd + K.** Opens message search, or focuses it when already open.

## Client only, no server or rules change

| Idea | Why it helps | Privacy note |
| --- | --- | --- |
| Draft recovery per room | A reload or the phone discarding the tab no longer loses a half-written message | Needs plaintext in `sessionStorage` until the tab closes. Encrypting it with the room key avoids that but is more work. Worth a decision first |
| Accent colour presets | Personal feel with no extra data | Many colours are hard-coded as `rgba(78,205,196,...)`, so this needs the palette moved to variables first |
| Message density (compact or roomy) | Fits more on small screens, or eases reading | None |
| Auto re-hide revealed spoilers after 30 seconds | Protects against someone looking over a shoulder | None |
| "Jump to first unread" pill | Quicker catch-up after being away | None |
| Larger tap targets option | Easier on small phones and for motor difficulties | None |
| Quote only part of a message | Replies stay short in long messages | Quote text is already encrypted with the reply |

## Needs a Firestore or rules change

| Idea | Why it helps | Cost |
| --- | --- | --- |
| Pinned message | Keeps the room's key info in view | A room-document field and a rule that limits who can write it |
| Polls | Quick group decisions | A new encrypted message type, plus vote documents and rules |
| View-once messages | Strong privacy for secrets | Needs delete-on-read semantics that cannot be guaranteed against a modified client, so it should be described honestly |

## Worth discussing

- Quiet hours for notification sounds.
- A "someone is typing" indicator that can be switched off per person.
- Per-room nicknames kept only on the device.
