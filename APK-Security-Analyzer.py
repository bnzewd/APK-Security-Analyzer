import os
import re
import zipfile
import tempfile
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

DEVELOPER = "مقتدى الكعبي"

BG = "#0b1020"
CARD = "#121a30"
ACCENT = "#60a5fa"
ACCENT2 = "#34d399"
TEXT = "#eef2ff"
MUTED = "#a5b4fc"
SECTION = "#0a0f1d"

SENSITIVE_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
]

class APKSecurityAnalyzer:
    def __init__(self, root):
        self.root = root
        self.root.title("📦 APK Security Analyzer")
        self.root.geometry("1080x760")
        self.root.configure(bg=BG)

        self.setup_style()
        self.build_ui()

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("Main.TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 22, "bold"))
        style.configure("Sub.TLabel", background=BG, foreground=MUTED, font=("Segoe UI", 10))
        style.configure("CardLabel.TLabel", background=CARD, foreground=TEXT, font=("Segoe UI", 10, "bold"))

        style.configure("Primary.TButton", background=ACCENT, foreground="black", padding=10, font=("Segoe UI", 10, "bold"))
        style.map("Primary.TButton", background=[("active", "#93c5fd")])

        style.configure("Success.TButton", background=ACCENT2, foreground="black", padding=10, font=("Segoe UI", 10, "bold"))
        style.map("Success.TButton", background=[("active", "#6ee7b7")])

        style.configure("Custom.TEntry", fieldbackground="#1b2545", foreground=TEXT, padding=10, borderwidth=0)

    def build_ui(self):
        main = ttk.Frame(self.root, style="Main.TFrame")
        main.pack(fill="both", expand=True, padx=20, pady=20)

        ttk.Label(main, text="📦 APK Security Analyzer", style="Title.TLabel").pack(anchor="w")
        ttk.Label(main, text=f"Developed by {DEVELOPER}", style="Sub.TLabel").pack(anchor="w", pady=(0, 14))

        top = ttk.Frame(main, style="Card.TFrame")
        top.pack(fill="x", pady=(0, 14))

        controls = ttk.Frame(top, style="Card.TFrame")
        controls.pack(fill="x", padx=16, pady=16)

        ttk.Label(controls, text="ملف APK", style="CardLabel.TLabel").grid(row=0, column=0, padx=(0, 10), sticky="w")
        self.file_var = tk.StringVar()
        ttk.Entry(controls, textvariable=self.file_var, width=62, style="Custom.TEntry").grid(row=0, column=1, sticky="ew")
        ttk.Button(controls, text="اختيار", command=self.pick_file, style="Primary.TButton").grid(row=0, column=2, padx=6)
        ttk.Button(controls, text="تحليل", command=self.analyze_apk, style="Primary.TButton").grid(row=0, column=3, padx=6)
        ttk.Button(controls, text="حفظ", command=self.save_result, style="Success.TButton").grid(row=0, column=4)
        controls.columnconfigure(1, weight=1)

        content = tk.Frame(main, bg=BG)
        content.pack(fill="both", expand=True)

        self.left = tk.Text(
            content,
            bg=SECTION,
            fg=TEXT,
            relief="flat",
            font=("Consolas", 10),
            wrap="word",
            padx=12,
            pady=12,
            insertbackground="white"
        )
        self.left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        self.right = tk.Text(
            content,
            bg=SECTION,
            fg=TEXT,
            relief="flat",
            font=("Consolas", 10),
            wrap="word",
            padx=12,
            pady=12,
            insertbackground="white"
        )
        self.right.pack(side="left", fill="both", expand=True, padx=(8, 0))

        self.status_var = tk.StringVar(value="جاهز")
        tk.Label(
            main,
            textvariable=self.status_var,
            bg="#111933",
            fg="#dbeafe",
            anchor="w",
            padx=12,
            pady=9,
            font=("Segoe UI", 9, "bold")
        ).pack(fill="x", pady=(12, 0))

    def pick_file(self):
        path = filedialog.askopenfilename(
            title="اختر ملف APK",
            filetypes=[("APK Files", "*.apk"), ("All Files", "*.*")]
        )
        if path:
            self.file_var.set(path)

    def set_text(self, widget, text):
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, text)

    def read_manifest_text(self, apk_path):
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()

            target = None
            for name in names:
                if name.lower().endswith("androidmanifest.xml"):
                    target = name
                    break

            if not target:
                raise ValueError("لم يتم العثور على AndroidManifest.xml داخل ملف APK.")

            data = zf.read(target)

            # هذا يعمل فقط إذا كان الـ manifest نصيًا/مفكوكًا مسبقًا
            try:
                return data.decode("utf-8", errors="ignore")
            except Exception:
                return data.decode("latin1", errors="ignore")

    def analyze_apk(self):
        apk_path = self.file_var.get().strip()
        if not apk_path or not os.path.isfile(apk_path):
            messagebox.showwarning("تنبيه", "اختر ملف APK صحيحًا أولاً.")
            return

        self.status_var.set("جاري تحليل APK...")
        self.root.update_idletasks()

        try:
            manifest_text = self.read_manifest_text(apk_path)

            permissions = re.findall(r'uses-permission[^>]*android:name="([^"]+)"', manifest_text)
            package_match = re.search(r'package="([^"]+)"', manifest_text)
            debuggable_match = re.search(r'android:debuggable="true"', manifest_text)
            backup_match = re.search(r'android:allowBackup="true"', manifest_text)
            cleartext_match = re.search(r'android:usesCleartextTraffic="true"', manifest_text)
            exported_count = len(re.findall(r'android:exported="true"', manifest_text))
            min_sdk = re.search(r'android:minSdkVersion="([^"]+)"', manifest_text)
            target_sdk = re.search(r'android:targetSdkVersion="([^"]+)"', manifest_text)

            risk_flags = []
            recommendations = []

            if debuggable_match:
                risk_flags.append("android:debuggable=true مفعّل.")
                recommendations.append("عطّل debuggable في نسخة الإنتاج.")

            if backup_match:
                risk_flags.append("android:allowBackup=true مفعّل.")
                recommendations.append("عطّل allowBackup إذا لم تكن هناك حاجة تشغيلية له.")

            if cleartext_match:
                risk_flags.append("android:usesCleartextTraffic=true مفعّل.")
                recommendations.append("امنع الاتصالات غير المشفرة واستخدم HTTPS فقط.")

            if exported_count > 0:
                risk_flags.append(f"يوجد {exported_count} مكونات مصدّرة exported=true.")
                recommendations.append("راجع كل المكونات المصدّرة وتأكد من حماية الوصول لها.")

            if min_sdk:
                try:
                    min_sdk_value = int(min_sdk.group(1))
                    if min_sdk_value < 23:
                        risk_flags.append(f"minSdkVersion منخفض نسبيًا: {min_sdk_value}.")
                        recommendations.append("راجع التوافق الأمني مع الإصدارات القديمة من أندرويد.")
                except ValueError:
                    pass

            sensitive_found = [p for p in permissions if p in SENSITIVE_PERMISSIONS]
            if sensitive_found:
                risk_flags.append(f"تم العثور على {len(sensitive_found)} صلاحيات حساسة.")
                recommendations.append("راجع ضرورة كل صلاحية حساسة وطبّق أقل صلاحيات ممكنة.")

            if not risk_flags:
                risk_flags.append("لم يتم العثور على مؤشرات واضحة ضمن الفحص الحالي.")
                recommendations.append("استكمل المراجعة اليدوية واختبار الإعدادات التشغيلية.")

            left_report = []
            left_report.append("=" * 52)
            left_report.append("APK INFO")
            left_report.append("=" * 52)
            left_report.append(f"File           : {apk_path}")
            left_report.append(f"Package        : {package_match.group(1) if package_match else 'Unknown'}")
            left_report.append(f"Min SDK        : {min_sdk.group(1) if min_sdk else 'Unknown'}")
            left_report.append(f"Target SDK     : {target_sdk.group(1) if target_sdk else 'Unknown'}")
            left_report.append("")
            left_report.append("=" * 52)
            left_report.append("PERMISSIONS")
            left_report.append("=" * 52)

            if permissions:
                for p in permissions:
                    tag = " [Sensitive]" if p in SENSITIVE_PERMISSIONS else ""
                    left_report.append(f"- {p}{tag}")
            else:
                left_report.append("No permissions found.")

            left_report.append("")
            left_report.append(f"Analyzed by: {DEVELOPER}")

            right_report = []
            right_report.append("=" * 52)
            right_report.append("RISK FLAGS")
            right_report.append("=" * 52)
            for item in risk_flags:
                right_report.append(f"- {item}")

            right_report.append("")
            right_report.append("=" * 52)
            right_report.append("RECOMMENDATIONS")
            right_report.append("=" * 52)
            for item in recommendations:
                right_report.append(f"- {item}")

            self.set_text(self.left, "\n".join(left_report))
            self.set_text(self.right, "\n".join(right_report))
            self.status_var.set("اكتمل تحليل APK.")

        except Exception as e:
            self.set_text(self.left, f"حدث خطأ أثناء التحليل:\n{e}")
            self.set_text(self.right, "")
            self.status_var.set("فشل التحليل.")

    def save_result(self):
        content = self.left.get("1.0", tk.END).strip() + "\n\n" + self.right.get("1.0", tk.END).strip()
        if not content.strip():
            messagebox.showwarning("تنبيه", "لا توجد نتيجة لحفظها.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
            initialfile="apk_security_report.txt"
        )
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(content)
            messagebox.showinfo("تم", "تم حفظ التقرير بنجاح.")

if __name__ == "__main__":
    root = tk.Tk()
    app = APKSecurityAnalyzer(root)
    root.mainloop()