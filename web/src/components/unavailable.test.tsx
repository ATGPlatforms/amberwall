import { act, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ButtonHTMLAttributes, ReactElement } from "react";
import { vi } from "vitest";
import { Button } from "./Button";
import { IconButton } from "./IconButton";

// W3 (M5c spec §5.6): Ruling N's swallow, finished. An unavailable control
// renders aria-disabled="true" and stays focusable (Button.test.tsx and
// IconButton.test.tsx pin that half). It used to swallow only its own
// onClick, and only the click's default: the click still bubbled to any
// ancestor's onClick, and every other handler a caller passed rode through
// `rest` untouched. Each family is pinned on both controls, because each
// renders its own <button>.

type Props = ButtonHTMLAttributes<HTMLButtonElement>;

const controls: { name: string; label: string; make: (p: Props) => ReactElement }[] = [
  { name: "Button", label: "Save", make: (p) => <Button {...p}>Save</Button> },
  { name: "IconButton", label: "Pause laptop", make: (p) => <IconButton icon="pause" label="Pause laptop" {...p} /> },
];

// Records which handlers ran, by name, so a failure says which one leaked.
function recorder() {
  const heard: string[] = [];
  const on = (name: string) => () => {
    heard.push(name);
  };
  return { heard, on };
}

describe.each(controls)("$name", ({ label, make }) => {
  const control = () => screen.getByRole("button", { name: label });

  test("unavailable: the click stops at the control, and no ancestor hears it", async () => {
    const { heard, on } = recorder();
    render(<div onClick={on("ancestor")}>{make({ disabled: true, onClick: on("onClick") })}</div>);
    await userEvent.click(control());
    expect(heard).toEqual([]);
  });

  test("unavailable: the caller's mouse handlers never run", () => {
    const { heard, on } = recorder();
    render(make({
      disabled: true,
      onMouseDown: on("onMouseDown"),
      onMouseUp: on("onMouseUp"),
      onDoubleClick: on("onDoubleClick"),
      onContextMenu: on("onContextMenu"),
      onClickCapture: on("onClickCapture"),
    }));
    fireEvent.mouseDown(control());
    fireEvent.mouseUp(control());
    fireEvent.click(control());
    fireEvent.doubleClick(control());
    fireEvent.contextMenu(control());
    expect(heard).toEqual([]);
  });

  test("unavailable: the caller's pointer handlers never run", () => {
    const { heard, on } = recorder();
    render(make({ disabled: true, onPointerDown: on("onPointerDown"), onPointerUp: on("onPointerUp") }));
    fireEvent.pointerDown(control());
    fireEvent.pointerUp(control());
    expect(heard).toEqual([]);
  });

  test("unavailable: the caller's key handlers never run", () => {
    const { heard, on } = recorder();
    render(make({ disabled: true, onKeyDown: on("onKeyDown"), onKeyUp: on("onKeyUp") }));
    fireEvent.keyDown(control(), { key: "Enter" });
    fireEvent.keyUp(control(), { key: "Enter" });
    expect(heard).toEqual([]);
  });

  test("unavailable: the caller's touch handlers never run", () => {
    const { heard, on } = recorder();
    render(make({ disabled: true, onTouchStart: on("onTouchStart"), onTouchEnd: on("onTouchEnd") }));
    fireEvent.touchStart(control());
    fireEvent.touchEnd(control());
    expect(heard).toEqual([]);
  });

  test("unavailable: the caller's focus handlers never run, and focus still lands", () => {
    const { heard, on } = recorder();
    render(make({ disabled: true, onFocus: on("onFocus"), onBlur: on("onBlur") }));
    act(() => control().focus());
    expect(control()).toHaveFocus();
    act(() => control().blur());
    expect(heard).toEqual([]);
  });

  // The other half of the contract: available, nothing is taken away. Every
  // handler above runs, in the order its event fired, and the click bubbles.
  test("available: every handler runs and the click reaches the ancestor", async () => {
    const { heard, on } = recorder();
    render(
      <div onClick={on("ancestor")}>
        {make({
          onClick: on("onClick"),
          onClickCapture: on("onClickCapture"),
          onMouseDown: on("onMouseDown"),
          onPointerDown: on("onPointerDown"),
          onKeyDown: on("onKeyDown"),
          onTouchStart: on("onTouchStart"),
          onFocus: on("onFocus"),
        })}
      </div>,
    );
    fireEvent.mouseDown(control());
    fireEvent.pointerDown(control());
    fireEvent.keyDown(control(), { key: "Enter" });
    fireEvent.touchStart(control());
    act(() => control().focus());
    fireEvent.click(control());
    expect(heard).toEqual([
      "onMouseDown", "onPointerDown", "onKeyDown", "onTouchStart", "onFocus",
      "onClickCapture", "onClick", "ancestor",
    ]);
  });

  test("unavailable: every prop that is not a handler still lands", () => {
    render(make({
      disabled: true,
      id: "save-now",
      title: "Saving",
      type: "submit",
      "aria-describedby": "why-not",
      "data-testid": "the-control",
    } as Props));
    const b = control();
    expect(b).toHaveAttribute("id", "save-now");
    expect(b).toHaveAttribute("title", "Saving");
    expect(b).toHaveAttribute("type", "submit");
    expect(b).toHaveAttribute("aria-describedby", "why-not");
    expect(b).toHaveAttribute("data-testid", "the-control");
    expect(b).toHaveAttribute("aria-disabled", "true");
  });

  // Only the click stops. A key must still travel to the document, where
  // useDialogTrap listens for Escape and Tab: React stops a native event at
  // its root, so a control that stopped its keys would strand every dialog
  // whose own button is unavailable while its action runs.
  test("unavailable: a key still reaches the document, where a dialog's trap listens", () => {
    const { heard, on } = recorder();
    const trap = vi.fn();
    document.addEventListener("keydown", trap);
    try {
      render(make({ disabled: true, onKeyDown: on("onKeyDown") }));
      fireEvent.keyDown(control(), { key: "Escape" });
      expect(heard).toEqual([]);
      expect(trap).toHaveBeenCalledTimes(1);
    } finally {
      document.removeEventListener("keydown", trap);
    }
  });
});
