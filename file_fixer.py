import os
from PyQt5.QtWidgets import QWidget, QPushButton, QLabel, QFileDialog, QVBoxLayout, QMessageBox

class FileFixerWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PacketFixer - File Fixer")
        self.setFixedSize(400, 300)
        layout = QVBoxLayout()

        self.label = QLabel("Upload a file to fix (image/pdf/html):")
        layout.addWidget(self.label)

        self.fix_btn = QPushButton("Select File to Fix")
        self.fix_btn.clicked.connect(self.fix_file)
        layout.addWidget(self.fix_btn)

        self.setLayout(layout)

    def fix_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open File", "", "All Files (*)")
        if not path:
            return

        with open(path, "rb") as f:
            data = f.read()

        fixed_data = data
        ext = "fixed"

        if data[:4] == b"\x89PNG":
            ext = "png"
            if not data.endswith(b"IEND\xaeB`\x82"):
                fixed_data += b"\x00\x00\x00\x00IEND\xaeB`\x82"

        elif data[:2] == b"\xff\xd8":
            ext = "jpg"
            if not data.endswith(b"\xff\xd9"):
                fixed_data += b"\xff\xd9"

        elif data[:4] == b"%PDF":
            ext = "pdf"
            if not b"%%EOF" in data:
                fixed_data += b"\n%%EOF"

        elif data.startswith(b"<html>") and not data.endswith(b"</html>"):
            ext = "html"
            fixed_data += b"\n</html>"

        save_path = path.replace(".", "_fixed.")
        with open(save_path, "wb") as f:
            f.write(fixed_data)

        QMessageBox.information(self, "File Fixed", f"Saved as: {save_path}")
