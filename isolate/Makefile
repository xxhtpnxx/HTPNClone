TARGET := iphone:clang:16.5:15.0
ARCHS = arm64
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = HTPNCloneIsolate
HTPNCloneIsolate_FILES = Tweak.x
HTPNCloneIsolate_FRAMEWORKS = UIKit Security
HTPNCloneIsolate_CFLAGS = -fobjc-arc -Wno-deprecated-declarations

include $(THEOS_MAKE_PATH)/tweak.mk
