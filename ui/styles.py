"""Shared high-contrast dark slate stylesheet for all modal dialogs and message boxes.

Prevents Qt's parent-widget color inheritance (light text from OverlayWindow) from
clashing with the default light Windows dialog background.
"""

from __future__ import annotations

DARK_DIALOG_STYLESHEET = """
QDialog, QMessageBox, QInputDialog {
    background-color: #0F172A;
    color: #F1F5F9;
    font-family: "Malgun Gothic", "Segoe UI", sans-serif;
    font-size: 12px;
}
QWidget {
    color: #F1F5F9;
    font-family: "Malgun Gothic", "Segoe UI", sans-serif;
    font-size: 12px;
}
QLabel {
    color: #F1F5F9;
    background-color: transparent;
}
QLabel#HintLabel {
    color: #94A3B8;
    font-size: 11px;
}
QGroupBox {
    color: #38BDF8;
    font-weight: bold;
    border: 1px solid #334155;
    border-radius: 7px;
    margin-top: 10px;
    padding: 10px 8px 8px 8px;
    background-color: #162033;
}
QGroupBox::title {
    subcontrol-origin: margin;
    left: 10px;
    padding: 0 6px;
    color: #38BDF8;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #1E293B;
    color: #F8FAFC;
    border: 1px solid #475569;
    border-radius: 5px;
    padding: 4px 7px;
    selection-background-color: #0284C7;
    selection-color: #FFFFFF;
}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {
    border: 1px solid #38BDF8;
}
QLineEdit:disabled, QSpinBox:disabled {
    background-color: #0F172A;
    color: #64748B;
    border-color: #1E293B;
}
QComboBox QAbstractItemView {
    background-color: #1E293B;
    color: #F8FAFC;
    border: 1px solid #475569;
    selection-background-color: #0284C7;
    selection-color: #FFFFFF;
}
QCheckBox, QRadioButton {
    color: #F1F5F9;
    spacing: 6px;
    background-color: transparent;
}
QCheckBox::indicator, QRadioButton::indicator {
    width: 15px;
    height: 15px;
    border: 1px solid #64748B;
    border-radius: 3px;
    background-color: #1E293B;
}
QRadioButton::indicator {
    border-radius: 8px;
}
QCheckBox::indicator:checked {
    background-color: #0EA5E9;
    border-color: #38BDF8;
}
QRadioButton::indicator:checked {
    background-color: #0EA5E9;
    border: 3px solid #1E293B;
}
QPushButton {
    background-color: #334155;
    color: #F8FAFC;
    border: 1px solid #475569;
    border-radius: 5px;
    padding: 5px 12px;
    font-weight: bold;
}
QPushButton:hover {
    background-color: #475569;
    border-color: #64748B;
}
QPushButton:pressed {
    background-color: #1E293B;
}
QTabWidget::pane {
    border: 1px solid #334155;
    border-radius: 6px;
    background-color: #0F172A;
}
QTabBar::tab {
    background-color: #1E293B;
    color: #94A3B8;
    padding: 6px 14px;
    margin-right: 3px;
    border-top-left-radius: 5px;
    border-top-right-radius: 5px;
}
QTabBar::tab:selected {
    background-color: #334155;
    color: #F8FAFC;
    font-weight: bold;
}
QScrollArea {
    border: 1px solid #334155;
    border-radius: 6px;
    background-color: #162033;
}
QSlider::groove:horizontal {
    height: 6px;
    background: #334155;
    border-radius: 3px;
}
QSlider::handle:horizontal {
    background: #38BDF8;
    width: 14px;
    margin: -4px 0;
    border-radius: 7px;
}
"""
