from pathlib import Path
from tempfile import TemporaryDirectory
from inventory import run
import shutil

with TemporaryDirectory() as tmp:
    folder = Path(tmp)
    config = folder / 'instance.json'
    shutil.copyfile(Path(__file__).parent / 'example/instance.json', config)
    first = folder / 'edition.txt'
    first.write_text('400')
    run(str(config), True)
    first.write_text('650')
    print('Revision', run(str(config), True)['change_counts'])
    shutil.copyfile(first, folder / 'copy.txt')
    print('Copy', run(str(config), True)['change_counts'])
