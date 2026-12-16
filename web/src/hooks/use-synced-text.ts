import * as React from "react";

/** A text field that follows its saved value until the user edits it. `conflict`: the saved value changed after that. */
export function useSyncedText(saved: string, { version = saved, locked = false } = {}) {
  const [state, setState] = React.useState({ text: saved, version, edited: false });
  const changed = state.version !== version;
  const reset = () => setState({ text: saved, version, edited: false });
  if (state.text === saved ? changed || state.edited : changed && !state.edited && !locked) reset();
  return {
    text: state.text,
    setText: (text: string) => setState((current) => ({ ...current, text, edited: true })),
    conflict: changed,
    reset,
  };
}
