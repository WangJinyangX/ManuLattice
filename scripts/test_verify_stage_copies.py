import io
import tarfile
import unittest
import verify_stage_copies as copies


def bundle(items):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w') as t:
        for name,payload in items:
            info=tarfile.TarInfo(name)
            if payload is None:
                info.type=tarfile.DIRTYPE
                t.addfile(info)
            else:
                info.size=len(payload)
                t.addfile(info,io.BytesIO(payload))
    stream.seek(0)
    return stream


class CopyProvenanceTest(unittest.TestCase):
    def test_bytes_match_even_when_destination_has_base_files(self):
        src=copies.inventory(bundle([('dist',None),('dist/index.html',b'page')]))
        dst=copies.inventory(bundle([('html',None),('html/index.html',b'page'),('html/50x.html',b'base')]))
        self.assertEqual(copies.summary(src,dst)['regularFiles'],1)
        self.assertEqual(copies.summary(src,dst)['bytes'],4)
        toggled=copies.inventory(bundle([('html',None),('html/index.html',b'PAGE')]))
        with self.assertRaises(ValueError):copies.summary(src,toggled)
        with self.assertRaises(ValueError):copies.summary(src,{})

    def test_rejects_duplicate_or_escaping_members_and_empty_evidence(self):
        for src in ([('dir',None)], [('dir/a',b'a'),('dir/a',b'a')], [('dir/../x',b'a')], [('/file',b'x')]):
            with self.assertRaises(ValueError):copies.inventory(bundle(src))

    def test_file_to_renamed_final_keeps_actual_hash_and_size(self):
        before=copies.inventory(bundle([('gosu',b'bin')]))
        after=copies.inventory(bundle([('installed',b'bin')]))
        self.assertEqual(copies.summary(before,after)['bytes'],3)
