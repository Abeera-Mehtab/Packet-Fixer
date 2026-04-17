import sys
from PyQt5.QtWidgets import QApplication, QWidget, QPushButton, QLabel, QVBoxLayout
import packet_processor
import file_fixer

class EntryWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PacketFixer - Entry")
        self.setFixedSize(400, 200)
        layout = QVBoxLayout()

        label = QLabel("Welcome to PacketFixer")
        label.setStyleSheet("font-size: 20px; font-weight: bold;")
        layout.addWidget(label)

        self.pcap_btn = QPushButton("Enter Packet File")
        self.pcap_btn.clicked.connect(self.open_packet_processor)
        layout.addWidget(self.pcap_btn)

        self.fix_btn = QPushButton("Fix Extracted Files")
        self.fix_btn.clicked.connect(self.open_file_fixer)
        layout.addWidget(self.fix_btn)

        self.setLayout(layout)

    def open_packet_processor(self):
        self.close()
        self.processor = packet_processor.PacketProcessorWindow()
        self.processor.show()

    def open_file_fixer(self):
        self.close()
        self.fixer = file_fixer.FileFixerWindow()
        self.fixer.show()

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = EntryWindow()
    window.show()
    sys.exit(app.exec_())
