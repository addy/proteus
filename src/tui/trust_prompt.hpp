#pragma once

#include "security/project_trust.hpp"
#include "tui/terminal.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace proteus::tui {

// The question whether to trust a project's .proteus folder, on a screen of its own.
// ask_project_trust() runs it in the terminal; the class works without one, for tests.
class TrustPrompt {
public:
    TrustPrompt(ProjectQuestion question, Theme theme, int64_t opened_ms);

    void render(CellBuffer& buf);

    // Returns the answer once the user has given it. Keys count only after a pause, so that
    // nothing typed before the question appeared can answer it.
    std::optional<ProjectAnswer> handle(const InputEvent& ev, int64_t now_ms);

private:
    struct Line {
        std::string text;
        int indent = 0;
        CellStyle style;
    };
    void layout(int width);

    ProjectQuestion question_;
    Theme theme_;
    std::vector<Line> lines_;
    int layout_width_ = -1;
    int page_ = 1;             // lines of the list that fit on the screen
    int scroll_ = 0;
    bool seen_all_ = false;    // the end of the list has been on the screen
    int selected_ = 1;
    bool settled_ = false;
    int64_t last_input_ms_;
};

ProjectAnswer ask_project_trust(const ProjectQuestion& question, const OverlayFS& overlay);

}  // namespace proteus::tui
