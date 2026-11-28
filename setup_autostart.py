import os
import sys

def setup_startup():
    # تحديد مسار مجلد بدء التشغيل في الويندوز
    startup_dir = os.path.join(os.getenv('APPDATA'), r'Microsoft\Windows\Start Menu\Programs\Startup')
    bat_path = os.path.join(startup_dir, 'AegisXDR_Silent.bat')
    project_dir = os.path.abspath(os.path.dirname(__file__))
    
    with open(bat_path, 'w') as f:
        f.write("@echo off\n")
        f.write(f"cd /d {project_dir}\n")
        f.write("call .\\.venv\\Scripts\\activate.bat\n")
        # استخدام pythonw لتشغيله كعملية خلفية مخفية تماماً بدون واجهة Console
        f.write("start /B pythonw main.py --collect-only\n")
    
    print(f"[+] Autostart installed successfully! AegisAI will now silently monitor at logon.")

if __name__ == "__main__":
    setup_startup()