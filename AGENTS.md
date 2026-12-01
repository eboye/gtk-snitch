# GTKSnitch agent instructions

## Undo and Redo controls

Follow the [standing UI requirements in the project plan](TODO.md#standing-ui-requirements) whenever adding or changing an Undo or Redo action.

- Use **Ctrl+Z** for Undo and both **Ctrl+Shift+Z** and **Ctrl+Y** for Redo where available.
- Place clickable, keyboard-focusable keycap hints beside their actions. Reuse the [shared shortcut controls](gtksnitch/firewall_ui.py) and their hover, focus, and pressed styles.
- Route the action button, keycap hint, and keyboard shortcut through the same handler, including any confirmation or preview. Keep hint visibility and sensitivity in sync with action availability.
- Scope shortcuts to the active screen, dialog, or menu. Preserve normal editing shortcuts in focused text fields.
- Verify the action button, each hint, and each keyboard shortcut. Check that unavailable actions stay inactive and that open dialogs and menus prevent activation of background actions.
