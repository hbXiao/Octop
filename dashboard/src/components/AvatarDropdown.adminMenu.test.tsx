import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

const i18nMock = vi.hoisted(() => ({
  t: (key: string) => key,
  i18n: { language: "zh" },
}));

vi.mock("react-i18next", () => ({
  useTranslation: () => i18nMock,
}));

vi.mock("react-router-dom", () => ({
  useNavigate: () => vi.fn(),
}));

vi.mock("../hooks/useUserRole", () => ({
  useUserRole: () => "user",
}));

vi.mock("../hooks/useIsMobile", () => ({
  useIsMobile: () => false,
}));

vi.mock("../context/LayoutModeContext", () => ({
  useLayoutMode: () => ({
    layoutMode: "classic",
    setLayoutMode: vi.fn(),
  }),
}));

vi.mock("../api/modules/auth", () => ({
  authApi: {
    me: () => Promise.resolve({ id: 1, username: "ada", has_password: true }),
    mfaStatus: () =>
      Promise.resolve({
        totp_verified: false,
        passkeys: [],
        recovery_remaining: 0,
        is_last_factor: false,
        can_enroll: true,
        has_password: true,
        sso_linked: false,
      }),
    getOauthStatus: () => Promise.resolve({ providers: [] }),
    updateProfile: vi.fn(),
    logout: vi.fn(),
  },
}));

vi.mock("../api/modules/preferences", () => ({
  preferencesApi: { setLocale: vi.fn() },
}));

vi.mock("./ThemeSwitcher", () => ({ default: () => null }));
vi.mock("./PaletteSwitcher", () => ({ default: () => null }));

vi.mock("../pages/Admin/Users/ProfileAvatar", () => ({
  ProfileAvatar: () => <span data-testid="profile-avatar" />,
  ProfileAvatarPicker: () => <div data-testid="avatar-picker" />,
}));

import AvatarDropdown from "./AvatarDropdown";

function makeUser(role: string, permissions: string[] = []) {
  return {
    id: 1,
    username: "ada",
    role,
    permissions,
    display_name: "Ada",
    locale: "zh",
  };
}

async function openMenu(user: ReturnType<typeof makeUser>) {
  const view = userEvent.setup();
  render(<AvatarDropdown user={user} placement="sidebar" />);
  await view.click(screen.getByRole("button", { name: /Ada/ }));
  return view;
}

const OPS_ITEMS = [
  "account.helpFeedback",
  "account.projectUrl",
  "account.checkUpdates",
];

describe("AvatarDropdown admin-only ops items", () => {
  it("hides help, project link, and update for plain users", async () => {
    await openMenu(makeUser("user"));

    for (const label of OPS_ITEMS) {
      expect(screen.queryByText(label)).not.toBeInTheDocument();
    }
    expect(screen.getByText("account.settings")).toBeInTheDocument();
  });

  it("shows all three for admin", async () => {
    await openMenu(makeUser("admin"));

    for (const label of OPS_ITEMS) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });

  it("shows all three when update is granted explicitly", async () => {
    await openMenu(makeUser("user", ["update"]));

    for (const label of OPS_ITEMS) {
      expect(screen.getByText(label)).toBeInTheDocument();
    }
  });
});
