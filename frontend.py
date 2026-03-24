import customtkinter as ctk
from tkinter import messagebox
import threading
import time
import os
from backend import MalwareBackend  # Linking the backend

class AppInterface(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        
        self.engine = MalwareBackend()
        self.target_drive = None

        
        self.title("USB Malware Detection")
        self.geometry("800x500")
        ctk.set_appearance_mode("light")

        
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        
        self.sidebar = ctk.CTkFrame(self, width=200)
        self.sidebar.grid(row=0, column=0, sticky="nsew", padx=10, pady=10)
        
        self.title_label = ctk.CTkLabel(self.sidebar, text="USB SHIELD", font=("Arial", 20, "bold"))
        self.title_label.pack(pady=20)

        self.status_lbl = ctk.CTkLabel(self.sidebar, text="Status: Monitoring...", text_color="red")
        self.status_lbl.pack(pady=10)

        self.scan_btn = ctk.CTkButton(self.sidebar, text="SCAN USB", state="disabled", command=self.start_scan)
        self.scan_btn.pack(pady=20)

        
        self.log_box = ctk.CTkTextbox(self, width=950, height=650)
        self.log_box.grid(row=0, column=1, padx=20, pady=20, sticky="nsew")

        self.progress = ctk.CTkProgressBar(self)
        self.progress.grid(row=1, column=1, padx=20, pady=(0, 20), sticky="ew")
        self.progress.set(0)

        
        threading.Thread(target=self.detect_usb, daemon=True).start()

    def add_log(self, text):
        self.log_box.insert("end", text + "\n")
        self.log_box.see("end")

    def detect_usb(self):
        while True:
            drive = self.engine.check_for_usb()
            if drive and drive != self.target_drive:
                self.target_drive = drive
                self.status_lbl.configure(text=f"USB Found: {drive}", text_color="green")
                self.scan_btn.configure(state="normal")
                messagebox.showinfo("Hardware Event", f"USB detected at {drive}. Ready to scan.")
            time.sleep(2)

    def start_scan(self):
        self.scan_btn.configure(state="disabled")
        self.log_box.delete("1.0", "end")
        threading.Thread(target=self.run_logic).start()

    def run_logic(self):
        self.add_log(f"--- Starting ML Scan on {self.target_drive} ---")
        
        files = []
        for root, _, filenames in os.walk(self.target_drive):
            for f in filenames:
                files.append(os.path.join(root, f))
        
        total = len(files)
        malware_found = 0

        for i, f_path in enumerate(files):
            self.progress.set((i + 1) / total)
            features = self.engine.extract_features(f_path)
            
            if features:
                result = self.engine.predict_file(features)
                if result == 1:
                    self.add_log(f"[!] THREAT: {os.path.basename(f_path)}")
                    malware_found += 1
                else:
                    self.add_log(f"[OK] Safe: {os.path.basename(f_path)}")
            time.sleep(0.05)

        self.add_log(f"\nScan Complete. Threats found: {malware_found}")
        if malware_found > 0:
            messagebox.showwarning("Infection Found", "The file is unsafe to open in your device.")
        else:
            messagebox.showinfo("Clean", "No malware detected. Drive is safe.")
        
        self.scan_btn.configure(state="normal")

if __name__ == "__main__":
    app = AppInterface()
    app.mainloop()