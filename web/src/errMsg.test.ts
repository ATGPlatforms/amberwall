import { ApiError } from "./api";
import { errMsg, placeRefusal, technicalDetail } from "./errMsg";
import {
  CANNOT_RENDER, GUEST_RANGE, REFUSED, SAYS_REFUSED, SAYS_UNRENDERABLE, UNRENDERABLE, WIFI_PASSWORD,
} from "./test/refusal";
import { SIGN_IN_REFUSED } from "./test/technicalDetails";

// M5c spec §2.4: a refusal carries every problem's sentence, not only the
// first, and a screen that says a refusal in one line says all of them.

const HOST = { path: "hostIp", message: "Amberwall needs its own address on your network, like 192.168.88.10." };

test("a refusal says every problem's sentence, in the server's order", () => {
  expect(errMsg(new ApiError(400, REFUSED.error, undefined, REFUSED.problems))).toBe(SAYS_REFUSED);
});

// The 409's error is the renderer's sentence and then the first problem's:
// the renderer's sentence is said once, before them all.
test("settings the router cannot be given say the renderer's sentence once, then every problem", () => {
  expect(errMsg(new ApiError(409, UNRENDERABLE.error, undefined, UNRENDERABLE.problems))).toBe(SAYS_UNRENDERABLE);
});

test("a refusal with no problems says its own sentence", () => {
  expect(errMsg(new ApiError(400, "There's nothing new to save."))).toBe("There's nothing new to save.");
  expect(errMsg(new ApiError(409, "a change is already being applied"))).toBe("a change is already being applied");
});

test("a failure with no answer at all says Amberwall cannot be reached", () => {
  expect(errMsg(new TypeError("Failed to fetch"))).toBe("Amberwall can't be reached from this browser");
});

// launch-safety spec T8: a failure to reach the router, sign in to it or
// finish talking to it carries the error behind its sentence, masked. errMsg
// says the sentence alone, and technicalDetail is the error's words, for a
// screen's "Technical details".
test("a router failure says its sentence alone, and its detail is its technical detail", () => {
  const ex = new ApiError(400, SIGN_IN_REFUSED, "sign-in-refused", [], "ssh: handshake failed");
  expect(errMsg(ex)).toBe(SIGN_IN_REFUSED);
  expect(technicalDetail(ex)).toBe("ssh: handshake failed");
});

test("a failure without a detail, or without an answer, has no technical detail", () => {
  expect(technicalDetail(new ApiError(409, "a change is already being applied"))).toBe("");
  expect(technicalDetail(new TypeError("Failed to fetch"))).toBe("");
});

// placeRefusal is for a form that shows a problem beside its field: each
// problem goes to the field fieldOf names, and a problem it names none for
// stays on the form's one line.
test("placeRefusal puts each problem at its field and leaves the rest on the line", () => {
  const ex = new ApiError(400, WIFI_PASSWORD.message, undefined, [WIFI_PASSWORD, HOST, GUEST_RANGE]);
  const placed = placeRefusal(ex, (path) => (path === "hostIp" ? "host" : path.startsWith("wifi.") ? "doc" : ""));
  expect(placed).toEqual({ line: GUEST_RANGE.message, fields: { doc: WIFI_PASSWORD.message, host: HOST.message } });
});

test("placeRefusal keeps the renderer's sentence on the line and joins a field's problems", () => {
  const ex = new ApiError(409, UNRENDERABLE.error, undefined, UNRENDERABLE.problems);
  expect(placeRefusal(ex, () => "doc")).toEqual({
    line: CANNOT_RENDER,
    fields: { doc: `${WIFI_PASSWORD.message} ${GUEST_RANGE.message}` },
  });
});

test("placeRefusal leaves a refusal with no problems on the line", () => {
  expect(placeRefusal(new ApiError(409, "a change is already being applied"), () => "doc"))
    .toEqual({ line: "a change is already being applied", fields: {} });
});
