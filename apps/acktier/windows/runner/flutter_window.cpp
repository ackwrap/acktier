#include "flutter_window.h"

#include <flutter/method_channel.h>
#include <flutter/standard_method_codec.h>

#include <optional>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter::MethodChannel<> channel(
      flutter_controller_->engine()->messenger(), "com.ackwrap.acktier/window",
      &flutter::StandardMethodCodec::GetInstance());
  channel.SetMethodCallHandler(
      [this](const flutter::MethodCall<>& call,
             std::unique_ptr<flutter::MethodResult<>> result) {
        if (call.method_name() == "redraw") {
          flutter_controller_->ForceRedraw();
          result->Success();
          return;
        }
        const bool preparing = call.method_name() == "prepare";
        if (!preparing && call.method_name() != "show") {
          result->NotImplemented();
          return;
        }
        const HWND window = GetHandle();
        if (!window) {
          result->Error("window_unavailable", "The main window is unavailable.");
          return;
        }
        if (preparing) {
          // Cover the native background until Flutter has rasterized a frame.
          const auto* dark = std::get_if<bool>(call.arguments());
          startup_dark_ = dark && *dark;
          const RECT bounds = GetClientArea();
          startup_cover_ = CreateWindowExW(
              WS_EX_LAYERED, L"STATIC", L"AckTier",
              WS_CHILD | WS_VISIBLE | SS_OWNERDRAW,
              0, 0, bounds.right, bounds.bottom, window, nullptr,
              GetModuleHandle(nullptr), nullptr);
          // Leave the Flutter surface in the compositor while covering it.
          if (!startup_cover_ ||
              !SetLayeredWindowAttributes(startup_cover_, 0, 254, LWA_ALPHA)) {
            result->Error("startup_cover_failed",
                          "Could not create the startup surface.");
            return;
          }
          SetWindowPos(startup_cover_, HWND_TOP, 0, 0, 0, 0,
                       SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
          ShowWindow(window, SW_SHOW);
          UpdateWindow(startup_cover_);
          SetForegroundWindow(window);
          if (!IsWindowVisible(window)) {
            result->Error("window_hidden",
                          "The main window did not become visible.");
            return;
          }
        } else {
          RemoveStartupCover();
        }
        result->Success();
      });

  return true;
}

void FlutterWindow::RemoveStartupCover() {
  if (startup_cover_) {
    const HWND cover = startup_cover_;
    startup_cover_ = nullptr;
    DestroyWindow(cover);
  }
}

void FlutterWindow::OnDestroy() {
  RemoveStartupCover();
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                               WPARAM const wparam,
                               LPARAM const lparam) noexcept {
  if (startup_cover_ && message == WM_DRAWITEM) {
    auto* item = reinterpret_cast<DRAWITEMSTRUCT*>(lparam);
    if (item && item->hwndItem == startup_cover_) {
      const int saved = SaveDC(item->hDC);
      const COLORREF background =
          startup_dark_ ? RGB(19, 20, 22) : RGB(235, 245, 245);
      const HBRUSH brush = CreateSolidBrush(background);
      FillRect(item->hDC, &item->rcItem, brush);
      DeleteObject(brush);
      SetBkMode(item->hDC, TRANSPARENT);
      SetTextColor(item->hDC,
                   startup_dark_ ? RGB(236, 247, 247) : RGB(17, 67, 68));
      DrawTextW(item->hDC, L"AckTier", -1, &item->rcItem,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
      RestoreDC(item->hDC, saved);
      return TRUE;
    }
  }
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
    case WM_SIZE:
      if (startup_cover_) {
        const RECT bounds = GetClientArea();
        SetWindowPos(startup_cover_, HWND_TOP, 0, 0, bounds.right, bounds.bottom,
                     SWP_NOACTIVATE);
      }
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
