import json
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[1]


class StudentNavigationTests(unittest.TestCase):
    def test_guide_links_all_119_lessons_in_curriculum_order(self):
        lessons = json.loads((ROOT / 'course-index.json').read_text())['lessons']
        guide = (ROOT / 'docs/lesson-guide.md').read_text()
        paths = re.findall(r'\[Guide\]\(\.\./(lessons/[^)]+)/README\.md\)', guide)
        self.assertEqual(len(paths), 119)
        self.assertEqual(paths, [lesson['directory'] for lesson in lessons])
        for lesson in lessons:
            self.assertIn(f"../{lesson['directory']}/worksheet.json", guide)
            self.assertIn(f"Lesson {lesson['lesson']}: {lesson['title']}", guide)

    def test_all_companion_examples_are_discoverable(self):
        guide = (ROOT / 'docs/lesson-guide.md').read_text()
        for readme in (ROOT / 'examples').glob('*/README.md'):
            with self.subTest(example=readme.parent.name):
                self.assertIn(f'../{readme.relative_to(ROOT).as_posix()}', guide)

    def test_local_markdown_links_resolve_inside_the_repository(self):
        for document in ROOT.rglob('*.md'):
            if '.git' in document.parts or '.venv' in document.parts:
                continue
            for target in re.findall(r'!?\[[^\]]*\]\(([^)]+)\)', document.read_text()):
                parsed = urlsplit(target)
                if parsed.scheme or parsed.netloc or not parsed.path:
                    continue
                resolved = (document.parent / unquote(parsed.path)).resolve()
                with self.subTest(document=str(document.relative_to(ROOT)), target=target):
                    self.assertTrue(resolved.is_relative_to(ROOT))
                    self.assertTrue(resolved.exists(), f'Missing link: {resolved}')


if __name__ == '__main__':
    unittest.main()
