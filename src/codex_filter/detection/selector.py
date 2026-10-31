"""Select applicable detectors using a prebuilt literal-clue index."""

from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field

from codex_filter.detection.base import Detector
from codex_filter.models import ContentFragment


@dataclass(frozen=True, slots=True)
class DetectorRegistration:
    """Selection clues live beside a detector, not inside its validation code."""

    detector: Detector
    clues: tuple[str, ...] = ()
    always_run: bool = False

    def __post_init__(self) -> None:
        if not self.always_run and not self.clues:
            raise ValueError("detector needs clues or must always run")
        if any(not clue.strip() for clue in self.clues):
            raise ValueError("selection clues must not be blank")


@dataclass(slots=True)
class _State:
    transitions: dict[str, int] = field(default_factory=dict)
    failure: int = 0
    detector_indexes: set[int] = field(default_factory=set)


class DetectorSelector:
    """Find all relevant detectors with one pass over each text and path.

    Literal clues are compiled into a small Aho-Corasick automaton at startup.
    The matcher reports overlapping clues and never applies a top-k limit.
    """

    def __init__(self, registrations: Sequence[DetectorRegistration]) -> None:
        if not registrations:
            raise ValueError("at least one detector must be registered")

        names = [registration.detector.name for registration in registrations]
        if any(not name for name in names) or len(names) != len(set(names)):
            raise ValueError("detector names must be non-empty and unique")

        self._registrations = tuple(registrations)
        self._always_run = {
            index
            for index, registration in enumerate(self._registrations)
            if registration.always_run
        }
        if not self._always_run:
            raise ValueError("at least one general detector must always run")

        self._states = [_State()]
        for index, registration in enumerate(self._registrations):
            for clue in registration.clues:
                self._add_clue(clue.casefold(), index)
        self._build_failure_links()

    def select(self, fragment: ContentFragment) -> tuple[Detector, ...]:
        """Return general detectors and every detector whose clue appears."""

        selected = set(self._always_run)
        selected.update(self._match(fragment.text))
        selected.update(self._match(fragment.json_pointer))
        return tuple(
            self._registrations[index].detector for index in sorted(selected)
        )

    def _add_clue(self, clue: str, detector_index: int) -> None:
        state = 0
        for character in clue:
            next_state = self._states[state].transitions.get(character)
            if next_state is None:
                next_state = len(self._states)
                self._states[state].transitions[character] = next_state
                self._states.append(_State())
            state = next_state
        self._states[state].detector_indexes.add(detector_index)

    def _build_failure_links(self) -> None:
        pending = deque(self._states[0].transitions.values())

        while pending:
            state = pending.popleft()
            for character, child in self._states[state].transitions.items():
                fallback = self._states[state].failure
                while fallback and character not in self._states[fallback].transitions:
                    fallback = self._states[fallback].failure

                self._states[child].failure = self._states[fallback].transitions.get(
                    character, 0
                )
                self._states[child].detector_indexes.update(
                    self._states[self._states[child].failure].detector_indexes
                )
                pending.append(child)

    def _match(self, text: str) -> set[int]:
        matches: set[int] = set()
        state = 0

        for character in text.casefold():
            while state and character not in self._states[state].transitions:
                state = self._states[state].failure
            state = self._states[state].transitions.get(character, 0)
            matches.update(self._states[state].detector_indexes)

        return matches
