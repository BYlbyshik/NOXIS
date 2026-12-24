from tgexport_core.media_policy import media_access, paid_media_locked, purchased_media_candidates


class MessageExtendedMediaPreview:
    def __init__(self):
        self.thumb = object()


class MessageExtendedMedia:
    def __init__(self, media):
        self.media = media


class MessageMediaDocument:
    pass


class MessageMediaPaidMedia:
    def __init__(self, items, stars_amount=25):
        self.extended_media = items
        self.stars_amount = stars_amount


class Message:
    def __init__(self, media):
        self.media = media


def test_unpurchased_paid_media_is_skipped_without_download_candidates():
    msg = Message(MessageMediaPaidMedia([MessageExtendedMediaPreview()], stars_amount=50))
    access = media_access(msg)
    assert access.is_paid is True
    assert access.locked is True
    assert access.preview_items == 1
    assert access.purchased_items == 0
    assert access.stars_amount == 50
    assert paid_media_locked(msg) is True
    assert purchased_media_candidates(msg) == []


def test_purchased_paid_media_exposes_revealed_media():
    revealed = MessageMediaDocument()
    msg = Message(MessageMediaPaidMedia([MessageExtendedMedia(revealed)], stars_amount=50))
    access = media_access(msg)
    assert access.is_paid is True
    assert access.locked is False
    assert access.purchased_items == 1
    assert purchased_media_candidates(msg) == [revealed]


def test_normal_media_is_not_paid():
    msg = Message(MessageMediaDocument())
    access = media_access(msg)
    assert access.is_paid is False
    assert access.locked is False
