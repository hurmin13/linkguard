import ssl, sys, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import diagnostics as dg
import test_ro
import alteon_ro as a

class DiagnosticTests(unittest.TestCase):
    def test_input_and_tls(self):
        for err,expected in [(TimeoutError(),'TIMEOUT'),(ssl.SSLCertVerificationError(),'TLS_CERT'),
            (ValueError('관리 인증서 지문 불일치. details'),'PIN_MISMATCH'),
            (ValueError('untrusted detail'),'TLS')]:
            self.assertEqual(dg.local_code(err,'tls'),expected)
        self.assertEqual(dg.local_code(ValueError(),'input'),'INPUT')
        self.assertEqual(dg.report(a.failure(a.HOSTS[0],'PIN_FILE'))['count'],0)
    def test_auth_diagnostic(self):
        rec=test_ro.reader(test_ro.Wire(a.HOSTS[0],a.SERVICE)).collect()
        result=dg.report(rec)
        self.assertEqual((result['step'],result['before'],result['count'],result['succeeded']),(2,1,2,1))
        self.assertIn('인증',result['message'])
        self.assertNotIn('realm',str(result))
        rec['events'][0]['result']='PARTIAL'
        self.assertEqual(dg.report(rec)['code'],'HTTP_401')

class PhaseTests(unittest.TestCase):
    setUp=test_ro.Session.setUp
    post=test_ro.Session.post
    def test_preflight_never_logs_in(self):
        self.assertEqual(self.slot.phase(),'idle')
        self.slot.enter({'test':True})
        self.assertEqual(self.slot.phase(),'tls')
        self.assertFalse(self.w[self.h].calls)
        self.slot.enter(self.form)
        self.assertEqual(self.slot.phase(),'web')
        self.slot.until=0
        self.slot.tick()
        self.assertEqual(self.slot.phase(),'expired')
    def test_explicit_close_and_auth_stop(self):
        self.slot.enter(self.form)
        self.m.handle(dict(op='stop',host=self.h))
        self.assertEqual(self.slot.phase(),'closed')
        self.w[self.h].fail=a.VIRTUAL
        self.slot.enter(self.form)
        self.assertEqual(self.slot.phase(),'auth')
        self.assertFalse(self.slot.bridge)
        before=len(self.w[self.h].calls)
        self.slot.tick()
        self.assertEqual(len(self.w[self.h].calls),before)

if __name__=='__main__':
    unittest.main()
