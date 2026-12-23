from reporter.report_builder import render_html, create_share_zip
import zipfile


def test_report_escapes_case_id(tmp_path):
    output = tmp_path / 'report.html'
    render_html({'case_id': '<b>example</b>', 'summary': {}, 'defender_status': {}}, output)
    html = output.read_text(encoding='utf-8')
    assert '&lt;b&gt;example&lt;/b&gt;' in html
    assert '<b>example</b>' not in html


def test_archive_name_stays_inside_case(tmp_path):
    case = tmp_path / 'case'
    share = case / 'share'
    share.mkdir(parents=True)
    (share / 'example.txt').write_text('synthetic')
    archive = create_share_zip(case, share, '../../outside')
    assert archive.parent == case
    with zipfile.ZipFile(archive) as z:
        assert z.namelist() == ['share/example.txt']
