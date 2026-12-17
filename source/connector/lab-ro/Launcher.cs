using System;
using System.Diagnostics;
using System.IO;
using System.Windows.Forms;
using Microsoft.Win32;
class Launcher {
    static string Python() {
        foreach (RegistryKey root in new [] { Registry.CurrentUser, Registry.LocalMachine }) {
            for (int i=20; i>=10; --i) {
                using(var key=root.OpenSubKey(@"Software\Python\PythonCore\3."+i+@"\InstallPath")) {
                    if(key==null) continue;
                    string location=key.GetValue(null) as string;
                    if(String.IsNullOrEmpty(location) || !Path.IsPathRooted(location) || location.StartsWith(@"\\")) continue;
                    var exe=Path.Combine(location,"python.exe");
                    if(File.Exists(exe)) return exe;
                }
            }
        }
        return null;
    }
    [STAThread] static int Main(string[] args) {
        bool check = args.Length==1 && args[0]=="--self-test";
        string home=AppDomain.CurrentDomain.BaseDirectory;
        try {
            string exe=Python();
            if(exe==null) throw new Exception("Python 3.10 이상 설치를 확인하거나 Start-L4-Lab.cmd를 실행하세요.");
            var script=(args.Length==1 && args[0]=="--probe")?"local_probe.py":"unify_lab.py";
            if(check) script="test_ro.py";
            var info=new ProcessStartInfo(exe,"-I -B -X utf8 \""+Path.Combine(home,script)+"\"");
            info.UseShellExecute=false;
            info.CreateNoWindow=true;
            info.WorkingDirectory=home;
            using(var proc=Process.Start(info)) {
                proc.WaitForExit();
                if(check) return proc.ExitCode;
                if(proc.ExitCode!=0) throw new Exception("시작 또는 실행 중 오류가 발생했습니다. 18741 포트를 기존 LAB이 사용 중이면 해당 창에서 Q로 종료하세요. 자세한 오류는 Start-L4-Lab.cmd에서 확인할 수 있습니다.");
            }
            return 0;
        } catch(Exception ex) { if(!check) MessageBox.Show(ex.Message,"L4 Unify 2.3.1 RO",MessageBoxButtons.OK,MessageBoxIcon.Warning); return 1; }
    }
}
