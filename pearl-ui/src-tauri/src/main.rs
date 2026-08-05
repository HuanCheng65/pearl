// A console window behind a graphical application is a Windows-only artefact
// of the default subsystem, and it is not wanted in a release build. Debug
// builds keep it: that is where the logs are read from.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    pearl_ui_lib::run_app()
}
