<?php
require_once("../../globals.php");

class ORDataObject { public function persist() {} }
class FormEntity extends ORDataObject {
    public $id;
    function __construct($id = null) { $this->id = $id; }
}
class GuardedCtrl extends Controller {
    public $form;
    function do_save() {
        EncounterFormAccess::assertFormBelongsToSessionPatient($_POST['id'], 'demo');
        $this->form = new FormEntity($_POST['id']);
        $this->form->persist();
    }
}
class UnguardedCtrl extends Controller {
    public $form;
    function do_save() {
        $this->form = new FormEntity($_POST['id']);
        $this->form->persist();
    }
}
$c = new UnguardedCtrl();
echo $c->do_save();
